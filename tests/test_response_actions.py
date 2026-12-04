from dlp.response_actions import TicketService


def test_generic_ticket_retries(monkeypatch):
    calls = []

    def fake_post(url, body, headers=None, timeout=20):
        calls.append(url)
        if len(calls) < 2:
            raise OSError("down")
        return {"key": "VAL-1"}

    ts = TicketService({"DLP_TICKET_ADAPTER": "generic", "DLP_TICKET_WEBHOOK_URL": "https://hooks.example/ticket"})
    ts.post = fake_post  # type: ignore[method-assign]
    out = ts.create({"id": "INC-1", "severity": "high", "channel": "endpoint", "summary": {}}, "analyst")
    assert out["key"] == "VAL-1"
    assert len(calls) == 2


def test_jira_requires_env():
    ts = TicketService({"DLP_TICKET_ADAPTER": "jira"})
    assert not ts.enabled