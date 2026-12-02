from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_msi_wxs_and_build_script_present():
    msi = ROOT / "deploy" / "agent" / "msi"
    assert (msi / "Product.wxs").read_text().find("dlp-agent-x64.exe") > 0
    assert (msi / "build.ps1").exists()
    assert (ROOT / "docs" / "MSI-INSTALL.md").exists()