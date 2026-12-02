"""Desktop clipboard and RDP-clipboard channel (agent/native/clipguard.cpp + `dlp-agent native-host --client clipguard`).

Two layers:
  * server / policy tests (always run, both databases): the new event types, internal/external semantics of
    clipboard:<app> and rdp-client:<name>, and the new rules R-EP-031 / R-EP-032;
  * live Windows tests (win32 + Go + the built dlp-clipguard-x64.exe): the real C++ component listens to the REAL
    Windows clipboard, the real Go agent binary decides with a policy bundle signed by the server, the coaching
    dialog is driven through its Win32 controls, and the resulting inbox events are ingested by the server.
    The RDP *session* is simulated (DLPCLIP_SIM_RDP_CLIENT) because this test PC is not an RDP session host;
    everything else (clipboard listener, ownership, replacement, dialog, child process, pipe protocol) is real.
    The user's clipboard text is saved before and restored after these tests.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import ROOT

PAN = "4111 1111 1111 1111"
PANS5 = "\n".join(["4111 1111 1111 1111", "5500 0000 0000 0004", "3400 0000 0000 009", "4012 8888 8888 1881",
                   "6011 0000 0000 0004"])


def ep_event(kind, dest, text, **kw):
    return {"type": kind, "id": f"cg-{kind}-{abs(hash((dest, text))) % 10**8}", "ts": "2026-11-26T10:00:00Z",
            "user": "erin@acme.example", "host": "WS-ERIN", "os": "windows", "destination": dest, "content": text,
            "size": len(text), "app": "clipguard:excel.exe", **kw}


def ingest(svc, P, *evs):
    from dlp.models import Channel
    out = svc.ingest(Channel.ENDPOINT, "\n".join(json.dumps(e) for e in evs), P("svc"))
    return [svc.store.get(i) for i in out["incidents"]]


# ------------------------------------------------------------------------------------------- server side
def test_destinations_internal_external(app):
    org = app.config["AGENTS"].policy_service.current()[0].org
    assert org.is_internal("clipboard:excel.exe")          # still on the managed PC
    assert not org.is_internal("rdp-client:home-pc")       # the RDP client device is outside
    assert not org.is_internal("rdp-client:ws-01.acme.example")


def test_local_clipboard_copy_rules(svc, P):
    # one card number copied locally: normal work, no incident (R-PCI-001 is external-only)
    assert ingest(svc, P, ep_event("clipboard_copy", "clipboard:excel.exe", f"card {PAN}")) == []
    # SAD on the local clipboard is transient, not storage: R-PCI-019 excludes clipboard_copy
    assert ingest(svc, P, ep_event("clipboard_copy", "clipboard:notepad.exe", "%B4111111111111111^DOE/J^28121010000000000?")) == []
    # bulk copy: audit only
    (inc,) = ingest(svc, P, ep_event("clipboard_copy", "clipboard:excel.exe", PANS5, outcome="completed"))
    assert [r["id"] for r in inc["rules"]] == ["R-EP-032"] and inc["outcome"] == "completed"
    assert inc["event_type"] == "clipboard_copy"


def test_rdp_clipboard_rules_and_outcome(svc, P):
    (inc,) = ingest(svc, P, ep_event("rdp_clipboard", "rdp-client:home-pc", f"pay {PAN}", outcome="blocked",
                                     outcome_detail="text taken off the clipboard 14 ms after the copy", inspection_ms=11))
    ids = {r["id"] for r in inc["rules"]}
    assert {"R-EP-031", "R-PCI-001"} <= ids
    assert inc["outcome"] == "blocked" and "14 ms" in inc["outcome_detail"]
    # SAD copied out of an RDP session is still caught by R-PCI-019
    (sad,) = ingest(svc, P, ep_event("rdp_clipboard", "rdp-client:home-pc", "CVV2: 123 card " + PAN))
    assert "R-PCI-019" in {r["id"] for r in sad["rules"]}


def test_agent_reported_outcomes_are_not_labelled_simulated(svc, P):
    """Found on the Hyper-V pilot: files the agent really removed from a share were shown as
    "[SIMULATED] endpoint-agent would apply ...". An outcome the agent reports is what happened on the PC."""
    (inc,) = ingest(svc, P, ep_event("network_share_copy", "172.30.128.51", f"card {PAN}", outcome="removed_after_write",
                                     outcome_detail="moved out of 172.30.128.51"))
    assert inc["simulated"] is False and inc["outcome"] == "removed_after_write"
    assert inc["summary"]["enforcement"].startswith("applied on the endpoint by the agent: removed_after_write")
    (old,) = ingest(svc, P, ep_event("network_share_copy", "172.30.128.52", f"card {PAN}"))   # no agent outcome
    assert old["simulated"] is True and "[SIMULATED]" in old["summary"]["enforcement"]


def test_outcome_reported_after_the_decision_clears_the_simulated_label(svc, P):
    """F17, found by the USB test on a physical laptop: a USB file is decided first and removed afterwards, and the
    agent reports `removed_after_write` through /api/agent/outcome. The incident still said
    "[SIMULATED] endpoint-agent would apply 'quarantine'"."""
    ev = {"type": "file_copy", "id": "usb-f17-1", "ts": "2026-11-28T17:22:15Z", "user": "erin@acme.example",
          "host": "WS-ERIN", "os": "windows", "content": f"card {PAN}", "size": 24, "dst_path": "E:/out/card.txt",
          "device": {"vid": "0781", "pid": "557c", "serial": "4C53", "vendor": "SanDisk", "product": "Cruzer",
                     "kind": "usb_mass_storage", "id": "0781:557c:4C53"}}
    (inc,) = ingest(svc, P, ev)
    assert inc["simulated"] is True and "[SIMULATED]" in inc["summary"]["enforcement"]
    done = svc.store.set_outcome(inc["id"], "removed_after_write", "post-write quarantine", "svc")
    assert done["simulated"] is False and done["outcome"] == "removed_after_write"
    assert done["summary"]["enforcement"] == "applied on the endpoint by the agent: removed_after_write (post-write quarantine)"
    # "completed" means the data went through: the label stays as it was
    (other,) = ingest(svc, P, {**ev, "id": "usb-f17-2", "content": f"other card {PAN}"})
    kept = svc.store.set_outcome(other["id"], "completed", None, "svc")
    assert kept["simulated"] is True and "[SIMULATED]" in kept["summary"]["enforcement"]


def test_inspection_missed_opens_coverage_gap(svc, P):
    """Browser (~15 s) and clipguard (~10 s) fail-open: the server records a Health coverage gap."""
    from dlp.models import Channel
    ev = ep_event("inspection_missed", "chatgpt.com", "", miss_reason="host_timeout", missed_kind="browser_upload",
                  outcome="completed", outcome_detail="fail-open: host_timeout (transfer allowed without inspection)",
                  content_note="inspection missed: host_timeout")
    ev.pop("content", None)
    ev["size"] = 0
    svc.ingest(Channel.ENDPOINT, json.dumps(ev), P("svc"))
    gaps = [g for g in svc.store.gaps() if g["connector"] == "agent-inspect:WS-ERIN" and not g.get("resolved_at")]
    assert gaps and "host_timeout" in gaps[0]["detail"] and "browser_upload" in gaps[0]["detail"]
    clip = ep_event("inspection_missed", "clipboard:excel.exe", "", miss_reason="host_timeout",
                    missed_kind="clipboard_copy", outcome="completed", id="cg-miss-2")
    clip.pop("content", None)
    svc.ingest(Channel.ENDPOINT, json.dumps(clip), P("svc"))
    again = [g for g in svc.store.gaps() if g["connector"] == "agent-inspect:WS-ERIN" and not g.get("resolved_at")]
    assert len(again) == 1 and again[0]["buffered_events"] >= 1


def test_policy_bundle_carries_clipboard_rules(app):
    from dlp.agents import b64u_dec
    b = app.config["AGENTS"].policy_bundle(None)["bundle"]
    payload = json.loads(b64u_dec(b.split(".")[1]))
    rules = {r["id"]: r for r in payload["rules"]}
    assert rules["R-EP-031"]["event_types"] == ["rdp_clipboard"] and rules["R-EP-031"]["action"] == "block_override"
    assert rules["R-EP-032"]["event_types"] == ["clipboard_copy"]
    assert "clipboard_copy" in rules["R-PCI-019"]["not_event_types"]


# ------------------------------------------------------------------------------------------- live Windows
CLIPGUARD = ROOT / "agent" / "dist" / "dlp-clipguard-x64.exe"
win = pytest.mark.skipif(sys.platform != "win32" or not CLIPGUARD.exists(), reason="needs Windows and agent/dist/dlp-clipguard-x64.exe")

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes as W

    u32 = ctypes.WinDLL("user32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    u32.GetClipboardData.restype = W.HANDLE
    u32.SetClipboardData.restype = W.HANDLE
    u32.SetClipboardData.argtypes = [W.UINT, W.HANDLE]
    u32.FindWindowW.restype = W.HWND
    u32.FindWindowW.argtypes = [W.LPCWSTR, W.LPCWSTR]
    u32.GetDlgItem.restype = W.HWND
    u32.GetDlgItem.argtypes = [W.HWND, ctypes.c_int]
    u32.SendMessageW.restype = ctypes.c_ssize_t
    u32.SendMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
    u32.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
    u32.RegisterClipboardFormatW.argtypes = [W.LPCWSTR]
    k32.GlobalAlloc.restype = W.HGLOBAL
    k32.GlobalAlloc.argtypes = [W.UINT, ctypes.c_size_t]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalLock.argtypes = [W.HGLOBAL]
    k32.GlobalUnlock.argtypes = [W.HGLOBAL]
    CF_UNICODETEXT = 13

    def _open():
        for _ in range(500):                              # up to 10 s: other apps may hold it briefly
            if u32.OpenClipboard(None):
                return
            time.sleep(0.02)
        raise RuntimeError("clipboard busy")

    def clip_get() -> str | None:
        _open()
        try:
            h = u32.GetClipboardData(CF_UNICODETEXT)
            if not h:
                return None
            p = k32.GlobalLock(h)
            try:
                return ctypes.wstring_at(p)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()

    def clip_set(text: str, private: bool = False):
        _open()
        try:
            u32.EmptyClipboard()
            data = (text + "\0").encode("utf-16-le")
            g = k32.GlobalAlloc(0x0002, len(data))
            ctypes.memmove(k32.GlobalLock(g), data, len(data))
            k32.GlobalUnlock(g)
            u32.SetClipboardData(CF_UNICODETEXT, g)
            if private:   # what password managers do
                fmt = u32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
                g2 = k32.GlobalAlloc(0x0002, 4)
                u32.SetClipboardData(fmt, g2)
        finally:
            u32.CloseClipboard()

    sh32 = ctypes.WinDLL("shell32", use_last_error=True)
    sh32.DragQueryFileW.argtypes = [W.HANDLE, W.UINT, W.LPWSTR, W.UINT]
    sh32.DragQueryFileW.restype = W.UINT

    def _put(fmt, data: bytes):
        g = k32.GlobalAlloc(0x0002, len(data))
        ctypes.memmove(k32.GlobalLock(g), data, len(data))
        k32.GlobalUnlock(g)
        u32.SetClipboardData(fmt, g)

    def clip_set_files(paths):
        """What Explorer puts on the clipboard for Ctrl+C on files: CF_HDROP (DROPFILES + wide paths)."""
        import struct
        data = struct.pack("<IiiII", 20, 0, 0, 0, 1) + "".join(str(p) + "\0" for p in paths).encode("utf-16-le") + b"\0\0"
        _open()
        try:
            u32.EmptyClipboard()
            _put(15, data)                                   # CF_HDROP
        finally:
            u32.CloseClipboard()

    def clip_set_image():
        import struct
        bih = struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 32, 0, 4, 0, 0, 0, 0) + b"\x00\x00\xff\x00"
        _open()
        try:
            u32.EmptyClipboard()
            _put(8, bih)                                     # CF_DIB, 1x1 pixel
        finally:
            u32.CloseClipboard()

    def clip_files() -> list[str]:
        _open()
        try:
            h = u32.GetClipboardData(15)
            if not h:
                return []
            n = sh32.DragQueryFileW(h, 0xFFFFFFFF, None, 0)
            out = []
            for i in range(n):
                buf = ctypes.create_unicode_buffer(1024)
                sh32.DragQueryFileW(h, i, buf, 1024)
                out.append(buf.value)
            return out
        finally:
            u32.CloseClipboard()

    def dialog():
        # only once shown: clipguard creates the window hidden, adds the buttons, then shows it. A click sent before
        # that was lost (seen on the dev laptop with Bitdefender, which slows process start-up).
        h = u32.FindWindowW("DLPClipGuardDialog", None)
        return h if h and u32.IsWindowVisible(h) and u32.GetDlgItem(h, 2) else None

    def dialog_text(hwnd, ctrl) -> str:
        c = u32.GetDlgItem(hwnd, ctrl)
        buf = ctypes.create_unicode_buffer(1024)
        # WM_GETTEXT, not GetWindowText: the latter cannot read an edit control of another process
        u32.SendMessageW(c, 0x000D, 1024, ctypes.addressof(buf))
        return buf.value

    def answer(hwnd, text: str | None, ok: bool):
        if text is not None:
            buf = ctypes.create_unicode_buffer(text)      # must outlive the call (Windows copies it cross-process)
            u32.SendMessageW(u32.GetDlgItem(hwnd, 100), 0x000C, 0, ctypes.addressof(buf))
            assert dialog_text(hwnd, 100) == text
        u32.SendMessageW(u32.GetDlgItem(hwnd, 1 if ok else 2), 0x00F5, 0, 0)   # BM_CLICK


def wait(fn, timeout=15.0, step=0.1):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


@pytest.fixture(scope="module")
def saved_clipboard():
    if sys.platform != "win32":
        yield
        return
    before = clip_get()
    yield
    clip_set(before or "")


@pytest.fixture
def clipstack(tmp_path, app, request):
    from test_agent import GO
    if sys.platform != "win32" or not CLIPGUARD.exists():
        pytest.skip("needs Windows and agent/dist/dlp-clipguard-x64.exe")
    if not os.path.exists(GO):
        pytest.skip("Go toolchain not available")
    request.getfixturevalue("saved_clipboard")
    agent = tmp_path / "dlp-agent.exe"
    subprocess.run([GO, "build", "-o", str(agent), "."], cwd=ROOT / "agent", check=True, timeout=600,
                   env={**os.environ, "CGO_ENABLED": "0"})
    data = tmp_path / "DLPAgent"           # Windows build: dataDir() = %ProgramData%\DLPAgent
    (data / "public" / "inbox").mkdir(parents=True)
    from dlp.agents import public_key_b64
    agents = app.config["AGENTS"]
    (data / "public" / "signing.pub").write_text(public_key_b64(agents.key))
    st = Stack(agent, data, tmp_path, app)
    yield st
    st.stop()


class Stack:
    def __init__(self, agent, data, tmp, app):
        self.agent, self.data, self.tmp, self.app = agent, data, tmp, app
        self.proc = None
        self.log = tmp / "clipguard.log"

    def publish(self):
        (self.data / "public" / "policy.bundle").write_text(self.app.config["AGENTS"].policy_bundle(None)["bundle"])

    def start(self, agent=None, **env):
        self.stop()
        e = {**os.environ, "PROGRAMDATA": str(self.tmp), "DLPCLIP_LOG": str(self.log), "DLPCLIP_NO_NOTIFY": "1",
             "DLPCLIP_SIM_HISTORY": "0", **env}
        self.proc = subprocess.Popen([str(CLIPGUARD), "run", "--agent", str(agent or self.agent)], env=e)
        assert wait(lambda: "started" in self.logtext()), self.logtext()
        time.sleep(0.3)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)
        self.proc = None
        for p in self.data.glob("public/*.seen"):
            p.unlink()

    def logtext(self):
        return self.log.read_text(encoding="utf-8", errors="replace") if self.log.exists() else ""

    def events(self):
        out = []
        for f in sorted((self.data / "public" / "inbox").glob("*.evt")):
            ev = json.loads(f.read_text(encoding="utf-8"))
            if ev.get("type") != "component_seen":
                out.append(ev)
        return out

    def take(self, n=1, timeout=15):
        evs = wait(lambda: len(self.events()) >= n and self.events(), timeout)
        assert evs and len(evs) == n, (self.events(), self.logtext())
        for f in (self.data / "public" / "inbox").glob("*.evt"):
            f.unlink()
        return evs


def server_view(app, ev):
    """What the server records for an inbox event (the service stamps id/host/os, see agent.processInbox)."""
    from dlp.models import Channel
    from conftest import principal
    svc = app.config["SVC"]
    ev = {**ev, "id": f"live-{time.time_ns()}", "host": "WS-TEST", "os": "windows"}
    out = svc.ingest(Channel.ENDPOINT, json.dumps(ev), principal("svc"))
    return [svc.store.get(i) for i in out["incidents"]]


def mutate_policy(app, fn):
    from test_agent_fleet import activate
    activate(app, fn)


@win
def test_live_monitor_mode_audits_without_touching_the_clipboard(clipstack):
    s = clipstack
    s.publish()                                           # default policy: endpoint channel in monitor mode
    s.start()
    clip_set(f"order ref 42, card {PAN}")                 # one card, local: nothing to report
    time.sleep(1.5)
    assert s.events() == []
    clip_set(PANS5)
    (ev,) = s.take()
    assert ev["type"] == "clipboard_copy" and ev["destination"].startswith("clipboard:")
    assert ev["outcome"] == "completed" and ev["local_rules"] == ["R-EP-032"] and ev["local_verdict"] == "alert"
    assert clip_get() == PANS5                            # monitor mode never changes the clipboard
    (inc,) = server_view(s.app, ev)
    assert [r["id"] for r in inc["rules"]] == ["R-EP-032"]  # server engine agrees with the local Go engine
    # the copy is inspected within a few hundred ms (measured, reported back by the C++ component)
    assert ev.get("inspection_ms", 0) < 2000
    s.stop()


@win
def test_live_rdp_block_removes_text_before_paste(clipstack):
    s = clipstack

    def enforce(raw):
        raw["channels"]["endpoint"]["mode"] = "enforce"
    mutate_policy(s.app, enforce)
    s.publish()
    s.start(DLPCLIP_SIM_RDP_CLIENT="HOME-PC")
    clip_set(f"customer card {PAN} exp 12/28")
    (ev,) = s.take()
    assert ev["type"] == "rdp_clipboard" and ev["destination"] == "rdp-client:home-pc"
    assert ev["local_verdict"] == "block" and {"R-EP-031", "R-PCI-001"} <= set(ev["local_rules"])
    assert ev["outcome"] == "blocked" and "ms after the copy" in ev["outcome_detail"]
    assert "Removed by the company data loss prevention policy" in clip_get()   # nothing left to paste
    (inc,) = server_view(s.app, ev)
    assert inc["outcome"] == "blocked" and {"R-EP-031", "R-PCI-001"} <= {r["id"] for r in inc["rules"]}
    # clipboard history on: Windows may keep its own copy -> the outcome must not claim "blocked"
    s.start(DLPCLIP_SIM_RDP_CLIENT="HOME-PC", DLPCLIP_SIM_HISTORY="1")
    clip_set(f"again {PAN}")
    (ev,) = s.take()
    assert ev["outcome"] == "removed_after_write" and "clipboard history" in ev["outcome_detail"]
    # local copy of the same text is not an RDP transfer: allowed, clipboard untouched
    s.start()
    clip_set(f"local {PAN}")
    time.sleep(1.5)
    assert s.events() == [] and clip_get() == f"local {PAN}"
    s.stop()


@win
def test_live_override_code_dialog(clipstack):
    s = clipstack

    def fn(raw):
        raw["channels"]["endpoint"]["mode"] = "enforce"
        for r in raw["rules"]:
            if r["id"] == "R-PCI-001":
                r["action"] = "block_override"
    mutate_policy(s.app, fn)
    s.publish()
    s.start(DLPCLIP_SIM_RDP_CLIENT="HOME-PC")
    # learn the Windows identity the agent reports (codes are bound to it)
    clip_set(f"probe {PAN}")
    hwnd = wait(dialog)
    assert hwnd, s.logtext()
    assert "Removed by the company" in clip_get()        # taken off the clipboard WHILE the user decides
    answer(hwnd, None, ok=False)
    # after Cancel the listener must still see the next copy (nested GetMessage used to drop it)
    (probe,) = s.take()
    assert probe["outcome"] == "blocked" and "chose not to continue" in probe["outcome_detail"]
    user = probe["user"]
    host = os.environ.get("COMPUTERNAME", "").upper()
    agents = s.app.config["AGENTS"]
    good = agents.issue_override(user if ("@" in user or "\\" in user) else f"{host}\\{user}", 30,
                                 "CHG-7 support session needs the card", "uma")["code"]
    other = agents.issue_override("bob@acme.example", 30, "CHG-7 support session needs the card", "uma")["code"]
    text = f"support case {PAN}"
    clip_set(text)
    hwnd = wait(dialog)
    assert hwnd, s.logtext()
    answer(hwnd, other, ok=True)
    assert wait(lambda: "another user" in dialog_text(dialog() or hwnd, 103)), "error not shown in the dialog"
    answer(dialog(), good, ok=True)
    (ev,) = s.take()
    assert ev["outcome"] == "allowed_override" and ev["justification"].startswith("IT override code ")
    assert wait(lambda: clip_get() == text)               # put back only after the valid code
    (inc,) = server_view(s.app, ev)
    assert inc["outcome"] == "allowed_override"
    s.stop()


@win
def test_live_justification_dialog(clipstack):
    s = clipstack

    def fn(raw):
        raw["channels"]["endpoint"]["mode"] = "enforce"
        for r in raw["rules"]:
            if r["id"] == "R-EP-031":
                r["action"] = "justify"
            if r["id"] in ("R-PCI-001", "R-CONF-006"):
                r["when"].setdefault("not_event_types", []).append("rdp_clipboard")
    mutate_policy(s.app, fn)
    s.publish()
    s.start(DLPCLIP_SIM_RDP_CLIENT="HOME-PC")
    text = f"refund for card {PAN}"
    clip_set(text)
    hwnd = wait(dialog)
    assert hwnd, s.logtext()
    answer(hwnd, "ok", ok=True)                           # too short: the agent refuses, the dialog says why
    assert wait(lambda: "10 characters" in dialog_text(dialog() or hwnd, 103))
    answer(dialog(), "customer refund ticket RF-2211 approved by team lead", ok=True)
    (ev,) = s.take()
    assert ev["local_verdict"] == "justify" and ev["outcome"] == "allowed_override"
    assert ev["justification"] == "customer refund ticket RF-2211 approved by team lead"
    assert wait(lambda: clip_get() == text)
    s.stop()


@win
def test_live_failure_modes(clipstack):
    s = clipstack
    s.publish()
    # agent host missing / unreachable: copy not inspected, logged, clipboard left alone (fail open);
    # the miss is written to the inbox as inspection_missed so Health can show a coverage gap
    s.start(agent=s.tmp / "missing" / "dlp-agent.exe")
    clip_set(PANS5)
    assert wait(lambda: "NOT inspected" in s.logtext()), s.logtext()
    assert clip_get() == PANS5
    miss = wait(lambda: next((e for e in s.events() if e.get("type") == "inspection_missed"), None))
    assert miss and miss.get("miss_reason") == "host_timeout"
    # content marked private by its source (password managers) is not inspected
    s.start()
    clip_set(PANS5, private=True)
    assert wait(lambda: "marked private" in s.logtext()), s.logtext()
    assert s.events() == []
    # tampered bundle: signature check fails in the agent, nothing is enforced, the reason is logged
    raw = (s.data / "public" / "policy.bundle").read_text()
    (s.data / "public" / "policy.bundle").write_text(raw[:-6] + ("AAAAAA" if not raw.endswith("AAAAAA") else "BBBBBB"))
    s.start()
    assert wait(lambda: "signature" in s.logtext()), s.logtext()
    clip_set(PANS5 + "\n")
    assert wait(lambda: "not inspected" in s.logtext()), s.logtext()
    assert s.events() == []
    # single instance per session
    r = subprocess.run([str(CLIPGUARD), "run", "--agent", str(s.agent)], timeout=20,
                       env={**os.environ, "DLPCLIP_LOG": str(s.log), "PROGRAMDATA": str(s.tmp)})
    assert r.returncode == 0 and "already running" in s.logtext()
    s.stop()


@win
def test_live_rdp_file_copy_inspected_blocked_and_restored(clipstack):
    s = clipstack

    def fn(raw):
        raw["channels"]["endpoint"]["mode"] = "enforce"
        for r in raw["rules"]:
            if r["id"] == "R-EP-031":
                r["action"] = "justify"
            if r["id"] in ("R-PCI-001", "R-CONF-006"):
                r["when"].setdefault("not_event_types", []).append("rdp_clipboard")
    mutate_policy(s.app, fn)
    s.publish()
    files = s.tmp / "files"
    files.mkdir()
    cards, notes, big = files / "cards.csv", files / "notes.txt", files / "big.bin"
    cards.write_text(f"name,card\nerin,{PAN}\n")
    notes.write_text("meeting at 10")
    big.write_bytes(b"x" * (6 << 20))                        # over the 5 MB per-file limit
    # files copied LOCALLY (no RDP): not this channel's business - left alone
    s.start()
    clip_set_files([cards])
    assert wait(lambda: "copied locally" in s.logtext()), s.logtext()
    assert s.events() == [] and clip_files() == [str(cards)]
    # inside an RDP session: every file is inspected; the sensitive one triggers the decision for the whole copy
    s.start(DLPCLIP_SIM_RDP_CLIENT="HOME-PC")
    clip_set_files([cards, notes, big])
    hwnd = wait(dialog)
    assert hwnd, s.logtext()
    assert clip_files() == [] and "Removed by the company" in clip_get()     # nothing to paste while deciding
    answer(hwnd, "vendor reconciliation approved in ticket FIN-88", ok=True)
    (ev,) = s.take()                                          # only the matching file produces an incident
    assert ev["type"] == "rdp_clipboard" and ev["file"] == "cards.csv" and ev["outcome"] == "allowed_override"
    assert ev["justification"] == "vendor reconciliation approved in ticket FIN-88"
    assert "big.bin (larger than 5 MB)" in ev["outcome_detail"]               # what was NOT inspected is on record
    assert wait(lambda: clip_files() == [str(cards), str(notes), str(big)])   # the file list is put back
    (inc,) = server_view(s.app, ev)
    assert inc["outcome"] == "allowed_override" and "R-EP-031" in {r["id"] for r in inc["rules"]}
    # cancel: the files stay off the clipboard
    clip_set_files([cards])
    hwnd = wait(dialog)
    answer(hwnd, None, ok=False)
    (ev,) = s.take()
    assert ev["outcome"] == "blocked" and "file cards.csv taken off the clipboard" in ev["outcome_detail"]
    assert clip_files() == []
    # an image is reported as not inspected (no OCR on the PC), never silently passed as "checked"
    clip_set_image()
    assert wait(lambda: "image copied" in s.logtext() and "not inspected" in s.logtext()), s.logtext()
    assert s.events() == []
    s.stop()


@win
def test_native_selftest():
    for arch in ("x64", "x86"):
        exe = ROOT / "agent" / "dist" / f"dlp-clipguard-{arch}.exe"
        r = subprocess.run([str(exe), "selftest"], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0 and "selftest ok" in r.stdout, r.stdout
