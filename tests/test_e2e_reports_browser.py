"""Browser end-to-end tests of the web console's Reports tab (headless Chrome via Playwright).

Skipped automatically if Playwright or a Chrome/Chromium binary is not available.
Runs the real Flask app on a free localhost port against SQLite (DB parity is covered by test_reports.py).
"""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import socket
import threading

import pytest

pw = pytest.importorskip("playwright.sync_api")
CHROME = os.environ.get("DLP_E2E_CHROME") or shutil.which("google-chrome") or shutil.which("chromium")
pytestmark = pytest.mark.skipif(not CHROME, reason="no Chrome/Chromium for browser tests")

DAY = "2026-11-20"
from test_reports import oracle  # noqa: E402  (independent expected figures)
N = oracle()["incidents"]
expect = pw.expect
import re  # noqa: E402


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    import yaml
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.rbac import token_hash
    from conftest import USERS, CHANNEL_SCOPE
    prev_legacy = os.environ.get("DLP_LEGACY_CONSOLE")
    os.environ["DLP_LEGACY_CONSOLE"] = "1"
    os.environ["DLP_PYTEST_STATIC_TOKENS"] = "1"
    tmp = tmp_path_factory.mktemp("e2e")
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}"), **({"channels": CHANNEL_SCOPE[n]}
                                                                         if n in CHANNEL_SCOPE else {})}
             for n, r in USERS.items()}
    (tmp / "users.yaml").write_text(yaml.safe_dump({"users": users}))
    app = create_app(f"sqlite:///{tmp / 'e2e.sqlite3'}", tmp / "users.yaml", tmp / "data", dev_mode=True)
    with app.test_client() as c:
        assert c.post("/api/dev/load-fixtures", headers={"Authorization": "Bearer tok-sam"},
                      json={"compliance_demo": False},
                      environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}", app
    srv.shutdown()
    if prev_legacy is None:
        os.environ.pop("DLP_LEGACY_CONSOLE", None)
    else:
        os.environ["DLP_LEGACY_CONSOLE"] = prev_legacy


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000}, accept_downloads=True)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    yield pg
    ctx.close()


def login(page, base, who):
    page.goto(base + "/")
    page.wait_for_load_state("networkidle")
    if page.locator("#tabs:not([hidden])").count():
        page.click("text=Sign out")
        page.wait_for_selector("#token", state="visible")
    page.fill("#token", f"tok-{who}")
    page.click("#token-form button")
    page.wait_for_selector("#tabs:not([hidden])")


def test_compliance_tab_shows_rmit_and_pci(page, server):
    login(page, server[0], "aud")
    page.get_by_role("button", name="Compliance", exact=True).click()
    expect(page.locator("#rmit-body tr")).to_have_count(5)
    expect(page.locator("#rmit-meta")).to_contain_text("Policy current")
    expect(page.locator("#pci-standard")).to_contain_text("4.0.1")
    with page.expect_download() as download:
        page.get_by_role("link", name="Download RMiT evidence (CSV)").click()
    assert download.value.suggested_filename == "bnm-rmit-evidence.csv"
    with open(download.value.path(), encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    assert any(row["reference"] == "Appendix 5 B.2" for row in rows)


def open_reports(page, frm=DAY, to=DAY):
    page.click("#tabs button[data-tab=reports]")
    page.wait_for_selector("#r-body .kpis")
    page.select_option("#r-preset", "custom")
    page.fill("#r-from", frm)
    page.fill("#r-to", to)
    page.click("#r-apply")
    # the page CSP forbids eval, so wait with locator assertions rather than wait_for_function
    expect(page.locator("#r-body .report-head .muted")).to_have_text(re.compile("^" + re.escape(frm)))


def kpi(page, label):
    k = page.locator(".k", has_text=re.compile(f"^{re.escape(label)}$", re.I))
    return page.locator(".kpis .tile").filter(has=k).locator(".v").inner_text()


def test_report_renders_and_matches_api(server, page):
    base, app = server
    login(page, base, "ana")
    open_reports(page)
    from dlp.reports import ReportParams
    api = app.config["REPORTS"].summary(ReportParams.build(DAY, DAY, None, None))
    o = oracle()
    assert kpi(page, "Incidents") == str(api["totals"]["incidents"]) == str(N)
    assert kpi(page, "High / critical") == str(o["by_severity"]["critical"] + o["by_severity"]["high"])
    would = sum(v["block"] + v["quarantine"] for v in api["enforcement_impact"]["would_have_been_stopped_in_monitor_mode"].values())
    assert kpi(page, "Would have been stopped") == str(would)
    assert kpi(page, "Exception-allowed transfers") == "2"          # EX-001 (E-002) + EX-003 (C-005)
    assert page.locator("#r-body .hbar").count() == len(api["top_rules"])
    assert page.locator(".legend > span").all_inner_texts() == ["network", "email", "endpoint", "cloud"]
    assert page.locator("text=SIMULATED ENFORCEMENT").is_visible()
    assert page.errors == []


def test_trend_tooltip_and_table_view(server, page):
    base, _ = server
    login(page, base, "ana")
    open_reports(page, "2026-11-18", "2026-11-22")
    assert page.locator("rect[data-day]").count() == 5
    page.hover('rect[data-day="2026-11-20"]')
    tip = page.locator("#tooltip")
    assert tip.is_visible()
    text = tip.inner_text()
    assert "2026-11-20" in text and "network" in text and "Total" in text and str(N) in text and "cloud" in text
    page.mouse.move(5, 5)
    page.hover("#r-body h2")
    assert tip.is_hidden()
    page.click("details.tableview summary")
    rows = page.locator("details.tableview tbody tr").all_inner_texts()
    assert len(rows) == 1 and rows[0].split("\t")[0] == "2026-11-20"


def test_channel_filter_and_no_channel_error(server, page):
    base, _ = server
    login(page, base, "ana")
    open_reports(page)
    page.uncheck('#r-channels input[value="network"]')
    page.uncheck('#r-channels input[value="endpoint"]')
    page.uncheck('#r-channels input[value="cloud"]')
    page.click("#r-apply")
    expect(page.locator(".kpis .tile .v").first).to_have_text("8")
    assert page.locator(".legend > span").all_inner_texts() == ["email"]
    page.uncheck('#r-channels input[value="email"]')
    page.click("#r-apply")
    assert "at least one channel" in page.locator("#r-error").inner_text()


def test_empty_range_shows_zeros(server, page):
    base, _ = server
    login(page, base, "ana")
    open_reports(page, "2026-01-01", "2026-01-31")
    assert kpi(page, "Incidents") == "0"
    assert page.locator("text=No data in this range.").count() >= 3
    assert page.locator("rect[data-day]").count() == 31
    assert page.errors == []


def test_invalid_range_shows_error(server, page):
    base, _ = server
    login(page, base, "ana")
    open_reports(page)
    page.fill("#r-from", "2026-11-25")
    page.fill("#r-to", "2026-11-01")
    page.click("#r-apply")
    expect(page.locator("#r-error")).to_contain_text("after")


def test_role_visibility(server, page):
    base, _ = server
    login(page, base, "val")                                   # viewer: reports yes, export no
    open_reports(page)
    assert page.locator("#r-csv-incidents").is_hidden() and page.locator("#r-csv-summary").is_hidden()
    assert page.locator("#r-print").is_visible()
    login(page, base, "eli")                                   # email-only analyst
    page.click("#tabs button[data-tab=reports]")
    page.wait_for_selector("#r-body .kpis")
    assert page.locator("#r-channels input").count() == 1
    open_reports(page)
    assert kpi(page, "Incidents") == "8"


def test_csv_downloads(server, page):
    base, _ = server
    login(page, base, "ana")
    open_reports(page)
    with page.expect_download() as d:
        page.click("#r-csv-incidents")
    dl = d.value
    assert dl.suggested_filename == "dlp-incidents-2026-11-20_to_2026-11-20.csv"
    rows = list(csv.reader(io.StringIO(open(dl.path(), encoding="utf-8").read())))
    assert rows[0][0] == "id" and len(rows) == N + 1
    with page.expect_download() as d:
        page.click("#r-csv-summary")
    text = open(d.value.path(), encoding="utf-8").read()
    assert f"totals,incidents,,{N}" in text.replace("\r", "")


def test_print_to_pdf(server, page, tmp_path):
    base, _ = server
    login(page, base, "aud")
    open_reports(page)
    page.emulate_media(media="print")
    assert page.locator(".top").is_hidden() and page.locator("#r-controls").is_hidden()
    assert page.locator(".print-only").first.is_visible()
    assert page.locator(".sim-banner").is_visible()
    out = tmp_path / "report.pdf"
    page.pdf(path=str(out), format="A4", landscape=True, print_background=True)
    data = out.read_bytes()
    assert data[:5] == b"%PDF-" and len(data) > 20_000


def test_no_csp_violations_or_inline_styles(server, page):
    base, _ = server
    violations = []
    page.on("console", lambda m: violations.append(m.text) if "Content Security Policy" in m.text else None)
    login(page, base, "sam")
    open_reports(page)
    for tab in ("overview", "incidents", "policy", "health", "audit", "reports"):
        page.click(f"#tabs button[data-tab={tab}]")
        page.wait_for_timeout(300)
    assert violations == [] and page.errors == []


# ---------------------------------------------------------------------------- PCI DSS tab + 12.10.7 checklist
def test_pci_tab_and_response_checklist(server, page):
    base, app = server
    login(page, base, "aud")
    page.click("#tabs button[data-tab=pci]")
    page.wait_for_selector("#pci-body tr")
    expect(page.locator("#pci-standard")).to_contain_text("PCI DSS v4.0.1")
    row = page.locator("#pci-body tr", has=page.locator("code", has_text=re.compile(r"^12\.10\.7$")))
    expect(row.locator(".pill")).to_have_text("ACTION")
    expect(page.locator("#pci-disc")).to_contain_text("azblob://acmestore/finance")
    with page.expect_download() as dl:
        page.click("#pci-csv")
    assert open(dl.value.path()).read().startswith("standard,PCI DSS v4.0.1")
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/pci-tab.png", full_page=True)
    assert not page.errors, page.errors

    # analyst works the 12.10.7 procedure in the incident drawer; the tab is hidden for them
    login(page, base, "ana")
    expect(page.locator("#tabs button[data-tab=pci]")).to_be_hidden()
    page.click("#tabs button[data-tab=incidents]")
    page.fill("#f-q", "R-PCI-020")
    page.click("#f-apply")
    page.locator("#inc-body tr", has_text="cloud").first.click()
    page.wait_for_selector("#d-checklist li")
    assert page.locator("#d-checklist li").count() == 4
    expect(page.locator("#d-compliance")).to_contain_text("12.10.7")
    for i in range(4):
        li = page.locator("#d-checklist li").nth(i)
        li.locator("input").fill(f"step {i + 1} done and verified")
        li.locator("button").click()
        expect(page.locator("#d-checklist li").nth(i).locator(".pill")).to_have_text("done")
    page.screenshot(path="docs/screenshots/pci-checklist.png", full_page=True)
    assert not page.errors, page.errors


# ---------------------------------------------------------------------------- endpoint agents tab
def test_agents_tab_request_and_two_person_approval(server, page):
    base, app = server
    from dlp.rbac import Principal, token_hash
    app.config["DIRECTORY"]._by_hash[token_hash("tok-uma")] = Principal("uma", ["user_admin"], [])
    with app.test_client() as c:
        assert c.post("/api/agent/heartbeat", headers={"Authorization": "Bearer tok-svc"}, json={
            "agent_id": "ag-browser00000001", "host": "WS-FIN-07", "os": "windows", "arch": "386", "version": "1.0.0",
            "user": "alice@acme.example", "protection": {"service_protected": True, "files_protected": True,
                                                         "config_protected": True}}).status_code == 200
    login(page, base, "sam")
    page.click("#tabs button[data-tab=agents]")
    row = page.locator("#ag-body tr", has_text="WS-FIN-07")
    expect(row).to_contain_text("1.0.0 (386)")
    expect(row).to_contain_text("not reported")
    expect(row.locator(".pill", has_text="protected")).to_be_visible()
    row.locator("select.ag-action").select_option("uninstall")
    row.locator("input").fill("CHG-4411 laptop decommissioned")
    row.locator("button", has_text="Request code").click()
    expect(row).to_contain_text("uninstall: pending")
    expect(row.locator("button", has_text="Approve")).to_have_count(0)        # requester cannot approve
    login(page, base, "uma")
    page.click("#tabs button[data-tab=agents]")
    row = page.locator("#ag-body tr", has_text="WS-FIN-07")
    row.locator("button", has_text="Approve").click()
    expect(page.locator("#ag-code-cmd")).to_contain_text("dlp-agent uninstall --code DLPA1.")
    page.screenshot(path="docs/screenshots/agents-tab.png", full_page=True)
    assert not page.errors, page.errors


def test_agents_tab_fleet_enrollment_releases_and_rings(server, page):
    """Enrollment token shown once, device credential/policy/ring columns, release promotion (two-person),
    override code - all through the console UI."""
    base, app = server
    agents = app.config["AGENTS"]
    login(page, base, "sam")
    page.click("#tabs button[data-tab=agents]")
    page.fill("#ag-en-label", "Finance laptops Q4 rollout")
    page.fill("#ag-en-group", "finance-pcs")
    page.click("#ag-enroll button[type=submit]")
    expect(page.locator("#ag-en-result")).to_contain_text("dlpe_")
    tok = [l for l in page.locator("#ag-en-result").inner_text().splitlines() if l.startswith("dlpe_")][0]
    expect(page.locator("#ag-en-body")).to_contain_text("Finance laptops Q4 rollout")
    with app.test_client() as c:
        cred = c.post("/api/agent/enroll", json={"enrollment_token": tok, "agent_id": "ag-browser00000002", "host": "WS-FIN-09",
                                                 "os": "windows", "arch": "amd64", "version": "1.0.0"}).json["credential"]
        assert c.post("/api/agent/heartbeat", headers={"Authorization": f"Bearer {cred}"}, json={
            "agent_id": "ag-browser00000002", "host": "WS-FIN-09", "os": "windows", "arch": "amd64", "version": "1.0.0",
            "channels": {"usb": True, "browser": True, "print": True}}).status_code == 200
    rel = agents.publish_release("1.1.0", {"x64": b"MZ" + b"0" * 100}, "rel-eng", "Q4 build")
    page.reload()
    login(page, base, "sam")
    page.click("#tabs button[data-tab=agents]")
    row = page.locator("#ag-body tr", has_text="WS-FIN-09")
    expect(row).to_contain_text("finance-pcs")
    expect(row).to_contain_text("device credential")
    expect(row.locator(".pill", has_text="browser")).to_be_visible()
    row.locator("select[title='update ring']").select_option("pilot")
    expect(page.locator("#ag-body tr", has_text="WS-FIN-09").locator("select[title='update ring']")).to_have_value("pilot")
    rrow = page.locator("#ag-rel-body tr", has_text="1.1.0")
    expect(rrow).to_contain_text("pilot")
    rrow.locator("button", has_text="Promote to all").click()
    expect(page.locator("#ag-rel-body tr", has_text="1.1.0").locator(".pill")).to_have_text("broad")
    assert agents.get_release(rel["serial"])["promoted_by"] == "sam"
    page.fill("#ag-ov-user", "erin@acme.example")
    page.fill("#ag-ov-reason", "INC-2231 vendor upload approved")
    page.click("#ag-override button[type=submit]")
    expect(page.locator("#ag-ov-result")).to_contain_text("DLPO1.")
    page.screenshot(path="docs/screenshots/agents-fleet.png", full_page=True)
    assert not page.errors, page.errors


def test_incident_drawer_full_content_view(server, page):
    """Captured full content: investigator views it with a justification; PAN masked; view audited."""
    import json as _json
    base, app = server
    from test_agent_fleet import activate
    activate(app, lambda raw: raw.__setitem__("evidence", {"full_content": {
        "enabled": True, "channels": ["endpoint"], "min_severity": "low", "days": 7}}))
    ev = {"type": "browser_upload", "id": "ui-content-1", "ts": "2026-11-26T10:00:00Z", "user": "alice@acme.example",
          "host": "WS-FIN-01", "os": "windows", "destination": "paste.example", "file": "refunds.txt",
          "content": "card 4111 1111 1111 1111 for Ali, cnic 35202-1234567-1"}
    with app.test_client() as c:
        iid = c.post("/api/ingest/endpoint", headers={"Authorization": "Bearer tok-svc"}, data=_json.dumps(ev)).json["incidents"][0]
    login(page, base, "ivy")
    page.evaluate(f"openIncident('{iid}')")
    expect(page.locator("#d-body")).to_contain_text("Captured full content")
    page.fill("#content-reason", "INC-3301 refund data review")
    page.click("#content-view")
    expect(page.locator("#d-body pre.evidence")).to_contain_text("35202-1234567-1")
    expect(page.locator("#d-body pre.evidence")).not_to_contain_text("4111 1111 1111 1111")
    assert app.config["STORE"].audit_entries(action="evidence.content_view")[0]["actor"] == "ivy"
    assert not page.errors, page.errors


# ---------------------------------------------------------------------------- overview (landing page), bulk actions, saved views
def test_overview_landing_bulk_close_and_saved_view(server, page):
    base, app = server
    login(page, base, "sam")
    expect(page.locator("#view-overview")).to_be_visible()             # overview is the landing page
    expect(page.locator("#ov-tiles .tile").first).to_be_visible()
    expect(page.locator("#ov-trend .ovbars .b")).to_have_count(14)
    expect(page.locator("#ov-latest tr").first).to_be_visible()
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/overview.png", full_page=True)
    expect(page.locator("#ov-tiles")).to_contain_text("Endpoint agents")     # admin-only part
    expect(page.locator("#ov-on-pc")).to_be_visible()
    expect(page.locator("#ov-gateway")).to_be_visible()
    expect(page.locator("#ov-on-pc .k")).to_have_text("Happened on the PC")
    expect(page.locator("#ov-gateway .k")).to_have_text("If a gateway existed")
    page.screenshot(path="docs/screenshots/overview-split.png", full_page=True)
    page.click("#ov-all")
    page.wait_for_selector("#inc-body tr")
    assert page.locator("#inc-body .row-sel").count() == 0                   # admin cannot change incidents
    login(page, base, "ana")                                                  # analyst: bulk actions
    expect(page.locator("#ov-tiles")).not_to_contain_text("Endpoint agents")
    page.click("#ov-all")
    page.wait_for_selector("#inc-body tr .row-sel")
    expect(page.locator("#bulk-bar")).to_be_hidden()
    boxes = page.locator("#inc-body .row-sel")
    boxes.nth(0).check()
    boxes.nth(1).check()
    expect(page.locator("#bulk-count")).to_have_text("2 selected")
    ids = [page.locator("#inc-body tr").nth(i).locator("code").first.inner_text() for i in range(2)]
    page.select_option("#bulk-status", "false_positive")
    page.fill("#bulk-resolution", "synthetic test data")
    page.click("#bulk-apply")
    expect(page.locator("#bulk-msg")).to_contain_text("2 changed")
    store = app.config["STORE"]
    assert all(store.get(i)["status"] == "false_positive" for i in ids)
    # saved view: name it inline (no prompt), chip stays selected after apply, then delete
    page.fill("#f-q", "R-PCI-020")
    page.fill("#f-view-name", "PCI 020")
    page.click("#f-save")
    expect(page.locator("#f-views")).to_have_value("PCI 020")
    expect(page.locator("#f-view-chip")).to_contain_text("PCI 020")
    expect(page.locator("#f-view-delete")).to_be_visible()
    expect(page.locator(".f-view-hint")).to_contain_text("This browser only")
    page.fill("#f-q", "")
    page.click("#f-apply")
    expect(page.locator("#f-view-chip")).to_be_hidden()
    page.select_option("#f-views", "PCI 020")
    expect(page.locator("#f-q")).to_have_value("R-PCI-020")
    expect(page.locator("#f-views")).to_have_value("PCI 020")
    expect(page.locator("#f-view-chip")).to_contain_text("PCI 020")
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/incidents-saved-view.png", full_page=True)
    page.click("#f-view-delete")
    expect(page.locator("#f-views option", has_text="PCI 020")).to_have_count(0)
    expect(page.locator("#f-view-chip")).to_be_hidden()
    expect(page.locator("#f-q")).to_have_value("R-PCI-020")
    assert not page.errors, page.errors


def test_policy_sample_tester(server, page):
    base, _app = server
    login(page, base, "paul")
    page.click("#tabs button[data-tab=policy]")
    page.wait_for_selector("#pol-sample-text")
    page.fill("#pol-sample-text", "card 4111 1111 1111 1111")
    page.fill("#pol-sample-reason", "synthetic classifier preview")
    page.click("#pol-sample-run")
    expect(page.locator("#pol-sample-idents")).to_contain_text("pci_card")
    expect(page.locator("#pol-sample-channels")).to_contain_text("R-PCI-001")
    expect(page.locator("#pol-sample-channels")).to_contain_text("block")
    expect(page.locator("#pol-sample-channels")).to_contain_text("alert")
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/policy-sample.png", full_page=True)
    assert not page.errors, page.errors


def test_incident_workbench_queues_case_actions_and_empty_state(server, page):
    """Queue-first incident workbench: chips, denser table, case bar, empty state, banner stays."""
    base, _app = server
    login(page, base, "sam")
    expect(page.locator(".sim-banner")).to_be_visible()
    expect(page.locator(".sim-banner")).to_contain_text("SIMULATED ENFORCEMENT")
    expect(page.locator("#ov-queue")).to_be_visible()
    expect(page.locator("#ov-queue-active")).to_contain_text("Open queue")
    page.click("#ov-queue-gateway")
    expect(page.locator("#view-incidents")).to_be_visible()
    expect(page.locator("#f-outcome")).to_have_value("not_verified")
    expect(page.locator("#inc-queue-gateway")).to_have_class(re.compile(r"\bon\b"))
    expect(page.locator("#inc-body tr").first).to_be_visible()
    expect(page.locator("#inc-body .row-sel")).to_have_count(0)   # admin cannot change incidents
    expect(page.locator("#inc-body button", has_text="Take")).to_have_count(0)
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/console-redesign-incidents-admin.png", full_page=True)

    login(page, base, "ana")
    page.click("#tabs button[data-tab=incidents]")
    page.wait_for_selector("#inc-body tr .row-sel")
    page.click("#inc-queue-unassigned")
    expect(page.locator("#f-assignee")).to_have_value("__unassigned__")
    expect(page.locator("#inc-body tr").first).to_be_visible()
    page.locator("#inc-body tr").first.click()
    expect(page.locator("#d-case")).to_be_visible()
    expect(page.locator("#d-assign-btn")).to_be_visible()
    expect(page.locator("#d-case-update")).to_be_visible()
    expect(page.locator("#d-case")).to_contain_text("Case actions")
    page.screenshot(path="docs/screenshots/console-redesign-case.png", full_page=True)
    page.click("#d-close")
    page.fill("#f-q", "zzznomatch-not-an-incident")
    page.click("#f-apply")
    expect(page.locator("#inc-body .empty-state h4")).to_have_text("No incidents in this queue")
    page.click("#f-clear")
    expect(page.locator("#f-q")).to_have_value("")
    expect(page.locator("#inc-body tr code").first).to_be_visible()
    page.locator("#inc-body button", has_text="Take").first.click()
    expect(page.locator("#inc-body")).to_contain_text("Yours")
    assert not page.errors, page.errors


def test_health_coverage_chips(server, page):
    base, _app = server
    login(page, base, "sam")
    page.click("#tabs button[data-tab=health]")
    expect(page.locator("#chip-fail-open")).to_contain_text("inbox events from the PC")
    expect(page.locator("#chip-unsigned")).to_contain_text("warning")
    expect(page.locator("#chip-usb")).to_contain_text("removed after write")
    expect(page.locator("#chip-policy-stale")).to_be_visible()
    page.screenshot(path="docs/screenshots/health-coverage.png", full_page=True)
    assert not page.errors, page.errors


def test_analyst_take_admin_cannot(server, page):
    """Take needs incident.update. sam.admin has no Take (RBAC, not a bug). ana is the test-suite
    analyst (same role as demo user ana.analyst) and can Take."""
    base, app = server
    login(page, base, "sam")
    expect(page.locator(".sim-banner")).to_contain_text("SIMULATED ENFORCEMENT")
    page.click("#tabs button[data-tab=incidents]")
    page.wait_for_selector("#inc-body tr")
    expect(page.locator("#inc-body button", has_text="Take")).to_have_count(0)
    expect(page.locator("#inc-body .row-sel")).to_have_count(0)
    page.locator("#inc-body tr").first.click()
    expect(page.locator("#d-case")).to_contain_text("Your role cannot take or change cases")
    expect(page.locator("#d-assign-btn")).to_have_count(0)
    expect(page.locator("#d-case-update")).to_have_count(0)
    page.click("#d-close")

    login(page, base, "ana")
    page.click("#tabs button[data-tab=incidents]")
    page.wait_for_selector("#inc-body tr .row-sel")
    expect(page.locator(".sim-banner")).to_contain_text("SIMULATED ENFORCEMENT")
    page.click("#f-clear")
    row = page.locator("#inc-body tr", has=page.locator("button", has_text="Take")).first
    expect(row).to_be_visible()
    iid = row.locator("code").first.inner_text()
    row.locator("button", has_text="Take").click()
    owned = page.locator("#inc-body tr", has=page.locator("code", has_text=iid))
    expect(owned).to_contain_text("Yours")
    assert app.config["STORE"].get(iid)["assignee"] == "ana"
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/incidents-take-analyst.png", full_page=True)
    assert not page.errors, page.errors


@pytest.fixture
def empty_fleet_server(tmp_path):
    """Own app with no heartbeats, so Overview/Agents show the empty-fleet copy."""
    import yaml
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.rbac import token_hash
    from conftest import USERS, CHANNEL_SCOPE
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}"), **({"channels": CHANNEL_SCOPE[n]}
                                                                         if n in CHANNEL_SCOPE else {})}
             for n, r in USERS.items()}
    (tmp_path / "users.yaml").write_text(yaml.safe_dump({"users": users}))
    app = create_app(f"sqlite:///{tmp_path / 'empty-fleet.sqlite3'}", tmp_path / "users.yaml",
                     tmp_path / "data", dev_mode=True)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}", app
    srv.shutdown()


def test_empty_fleet_copy_when_no_agents(empty_fleet_server, page):
    """Honest empty state: none enrolled, not a green 0/0/0 healthy fleet. Banner stays."""
    base, _app = empty_fleet_server
    login(page, base, "sam")
    expect(page.locator(".sim-banner")).to_contain_text("SIMULATED ENFORCEMENT")
    expect(page.locator("#ov-agents")).to_be_visible()
    expect(page.locator("#ov-agents .k")).to_have_text("Endpoint agents")
    expect(page.locator("#ov-agents .v")).to_have_text("0")
    expect(page.locator("#ov-agents .s")).to_contain_text("None enrolled")
    expect(page.locator("#ov-agents .s")).to_contain_text("not a live fleet")
    page.click("#ov-agents")
    expect(page.locator("#view-agents")).to_be_visible()
    expect(page.locator("#ag-empty-tile .s")).to_contain_text("None enrolled in this lab")
    expect(page.locator("#ag-body .empty-state h4")).to_have_text("No Windows agents enrolled")
    expect(page.locator("#ag-body .empty-state p")).to_contain_text("synthetic data only")
    expect(page.locator("#ag-body .empty-state p")).to_contain_text("Do not install on real endpoints")
    expect(page.locator("#ag-body .empty-state p")).to_contain_text("console mode versus installed service")
    expect(page.locator("#ag-empty-enroll")).to_be_visible()
    os.makedirs("docs/screenshots", exist_ok=True)
    page.screenshot(path="docs/screenshots/agents-empty-fleet.png", full_page=True)
    assert not page.errors, page.errors
