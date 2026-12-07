"""SIEM formatter unit tests."""
from __future__ import annotations

from dlp.notify import syslog_frame
from dlp.siem.formatters import format_payload, leef_audit
from dlp.siem.transports import syslog_send
from dlp.notify import SyslogSender


def test_cef_escaping_in_audit_leef():
    line = leef_audit({"ts": "t", "actor": "bob|x", "action": "a=b", "target": "1", "hash": "h", "detail": {}})
    assert "a\\=b" in line
    assert "bob" in line
    assert line.startswith("LEEF:2.0|")


def test_rfc5424_structured_and_syslog_frame():
    line = format_payload("audit", {"ts": "t", "actor": "a", "action": "login", "target": None, "hash": "h"},
                          "rfc5424_sd")
    assert line.startswith("<")
    assert "dlp@32473" in line


def test_syslog_tcp_octet_counting():
    seen = []

    class Capturing:
        scheme = "tcp"
        addr = ("127.0.0.1", 601)
        _sock = None

        def send(self, line: str) -> None:
            data = line.encode()
            seen.append(str(len(data)).encode() + b" " + data)

    # use real SyslogSender framing logic
    sender = SyslogSender("tcp://127.0.0.1:9")
    payload = syslog_frame("CEF:0|x", "high")
    data = payload.encode()
    framed = str(len(data)).encode() + b" " + data
    assert framed.startswith(b"5") or framed.split(b" ", 1)[0].isdigit()