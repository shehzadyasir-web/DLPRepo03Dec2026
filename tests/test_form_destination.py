"""Exercise the shipped content script with a deterministic native-host verdict in Chrome."""
import os
from pathlib import Path

import pytest

pw = pytest.importorskip("playwright.sync_api")
ROOT = Path(__file__).resolve().parents[1]


def test_submitter_destination_and_replay(pw_chrome):
    page = pw_chrome.new_page()
    requests = []

    def route(request):
        if request.request.method == "POST":
            requests.append((request.request.url, request.request.post_data))
        request.fulfill(content_type="text/html", body="""<form method=post action="/allowed">
            <input name=note value="synthetic"><button id=go formaction="https://outside.test/post">Send</button></form>""")

    page.route("**/*", route)
    page.add_init_script("""window.chrome.runtime = {sendMessage(m, cb) { const reply = value => setTimeout(() => cb(value), 0);
        if (m.type === 'inspect') {
            window.checked = m.url;
            if (window.changeTarget) document.querySelector('button').formAction='https://outside.test/new';
            reply({verdict: new URL(m.url).hostname === 'outside.test' ? 'block' : 'allow'});
        } else reply({ok:true});
    }};""")
    page.goto("https://inside.test/form")
    page.add_script_tag(path=ROOT / "extension/content.js")
    page.click("#go")
    page.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=3000)
    assert page.evaluate("checked") == "https://outside.test" and requests == []
    page.locator("button.primary").click()
    page.eval_on_selector("#go", "b => {b.removeAttribute('formaction'); window.changeTarget=true}")
    page.click("#go")
    page.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=3000)
    assert requests == []
    page.locator("button.primary").click()
    page.eval_on_selector("#go", "b => {b.removeAttribute('formaction'); window.changeTarget=false}")
    page.click("#go")
    page.wait_for_url("**/allowed")
    assert requests == [("https://inside.test/allowed", "note=synthetic")]


@pytest.mark.parametrize("text,attachment,blocked", [
    ("restricted", "agenda", True), ("agenda", "restricted", True), ("agenda", "minutes", False),
])
def test_mixed_paste_releases_only_approved_content(pw_chrome, text, attachment, blocked):
    page = pw_chrome.new_page()
    page.route("https://paste.test/", lambda route: route.fulfill(content_type="text/html", body="<textarea></textarea>"))
    page.goto("https://paste.test/")
    page.evaluate("""() => {
        window.received = [];
        window.outcomes = [];
        window.chrome.runtime = {sendMessage(m, cb) {
            const value = m.file_b64 ? atob(m.file_b64) : m.text;
            if (m.type === 'outcome') outcomes.push(m.outcome);
            setTimeout(() => cb({ok:true, verdict:value === 'restricted' ? 'block' : 'allow'}), 0);
        }};
        document.addEventListener('paste', async e => {
            const dt = e.clipboardData;
            const text = dt.getData('text/plain');
            received.push([text, await dt.files[0].text()]);
        });
    }""")
    page.add_script_tag(path=ROOT / "extension/content.js")
    page.evaluate("""([text, file]) => {
        const data = new DataTransfer();
        data.items.add(new File([file], 'sample.txt', {type:'text/plain'}));
        data.setData('text/plain', text);
        document.querySelector('textarea').dispatchEvent(new ClipboardEvent('paste',
            {clipboardData:data, bubbles:true, cancelable:true}));
    }""", [text, attachment])
    page.wait_for_function("received.length || document.querySelector('[data-dlp-dialog]')")
    if blocked:
        assert page.evaluate("received") == []
        page.locator("[data-dlp-dialog=block] button.primary").click()
        page.wait_for_function("outcomes.includes('blocked')")
        assert page.evaluate("received") == []
    else:
        assert page.evaluate("received") == [[text, attachment]]


@pytest.fixture
def pw_chrome():
    with pw.sync_playwright() as engine:
        path = os.environ.get("DLP_E2E_CHROME") or engine.chromium.executable_path
        if not Path(path).is_file():
            pytest.skip("Chrome/Chromium unavailable")
        browser = engine.chromium.launch(executable_path=path)
        try:
            yield browser
        finally:
            browser.close()
