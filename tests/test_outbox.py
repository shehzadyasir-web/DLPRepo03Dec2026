import json
import threading
import time

from dlp.notify import Notifier
from dlp import outbox


def test_durable_outbox_delivers_webhook(app, monkeypatch):
    db = app.config["DB"]
    monkeypatch.setenv("DLP_NOTIFY_DURABLE", "1")
    monkeypatch.setenv("DLP_WEBHOOK_URL", "https://hooks.example/dlp")
    monkeypatch.setenv("DLP_ALERT_MIN_SEVERITY", "low")
    sent = []
    n = Notifier.from_env(db=db)
    n._post = lambda url, body: sent.append(body)
    n._ensure_worker()
    n.incident({"id": "INC-00000001", "severity": "high", "channel": "email", "event_type": "send",
                "user": "u@x", "destination": "d", "rules": [{"id": "R-1", "name": "test"}], "summary": {},
                "desired_action": "alert", "effective_action": "alert", "mode": "monitor", "simulated": True,
                "outcome": "not_verified", "status": "open"})
    deadline = time.time() + 5
    while time.time() < deadline and not sent:
        time.sleep(0.1)
    assert sent
    rows = db.execute("SELECT status FROM notify_outbox")
    assert rows and rows[0]["status"] == "sent"


def test_outbox_enqueue_is_durable(app):
    db = app.config["DB"]
    outbox.enqueue(db, "webhook", {"x": 1})
    row = db.execute("SELECT kind, payload, status FROM notify_outbox")[0]
    assert row["kind"] == "webhook" and json.loads(row["payload"]) == {"x": 1}
    assert row["status"] == "pending"