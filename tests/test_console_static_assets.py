"""Built React console must serve real /assets/* files, not SPA index.html."""
from __future__ import annotations

import pytest

from conftest import ROOT


@pytest.fixture
def react_app(db, users_file, tmp_path, monkeypatch):
    dist = ROOT / "dlp" / "web" / "dist"
    if not (dist / "index.html").is_file():
        pytest.skip("run: cd console && npm run build")
    from dlp import app as appmod

    monkeypatch.setattr(appmod, "Database", lambda url: db)
    monkeypatch.setenv("DLP_LEGACY_CONSOLE", "0")
    app = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    app.config["TESTING"] = True
    return app.test_client()


def test_assets_js_not_html(react_app):
    assets = list((ROOT / "dlp/web/dist/assets").glob("*.js"))
    if not assets:
        pytest.skip("no built JS assets")
    name = f"assets/{assets[0].name}"
    r = react_app.get("/" + name)
    assert r.status_code == 200
    assert b"function" in r.data or b"const" in r.data or b"var " in r.data
    assert b"<html" not in r.data[:200].lower()


def test_spa_fallback_for_unknown_route(react_app):
    r = react_app.get("/incidents")
    assert r.status_code == 200
    assert b'id="root"' in r.data or b"id='root'" in r.data