#!/usr/bin/env python3
"""Build the enterprise force-install kit for the DLP browser extension (Chrome and Edge, Windows).

    python extension/deploy/make_kit.py --update-url https://dlp.example.com/ext/updates.xml \
        --crx-url https://dlp.example.com/ext/company-dlp.crx --out dist/extension-kit

Writes into --out:
  updates.xml              update manifest (Omaha/gupdate format) that you host next to the .crx
  chrome-policy.reg        HKLM policies for Chrome: force-install, pin, block disabling, allow the native host
  edge-policy.reg          the same for Microsoft Edge
  remove-policy.reg        removes everything the two files above add (rollback)
  intune-chrome.json / intune-edge.json   the same settings as Intune Settings-catalog / OMA-URI values
  README.txt               what to do with each file

The extension ID comes from extension/KEY_ID.txt (fixed by the public key in manifest.json), the version
from manifest.json. Packing the .crx needs the matching private key, which is NOT in this repository:
    chrome.exe --pack-extension=<repo>\\extension --pack-extension-key=<path to the private .pem>
Force-install from a non-Web-Store URL only works on managed devices (domain-joined, Intune/MDM-enrolled, or
enrolled in Chrome Enterprise Core / Edge management); on unmanaged Windows PCs Chrome ignores the policy.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXT = HERE.parent
NATIVE_HOST = "com.acme.dlp"
BROWSERS = {"chrome": r"SOFTWARE\Policies\Google\Chrome", "edge": r"SOFTWARE\Policies\Microsoft\Edge"}


def reg_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def settings(ext_id: str, update_url: str) -> dict:
    """ExtensionSettings policy value: force-installed, pinned, cannot be turned off or removed by the user."""
    return {ext_id: {"installation_mode": "force_installed", "update_url": update_url,
                     "toolbar_pin": "force_pinned", "override_update_url": True}}


def reg_file(browser: str, ext_id: str, update_url: str) -> str:
    base = BROWSERS[browser]
    lines = ["Windows Registry Editor Version 5.00", "",
             f"; {browser}: force-install the DataWarden Browser Guard extension ({ext_id}) and allow its native host",
             f"[HKEY_LOCAL_MACHINE\\{base}\\ExtensionInstallForcelist]",
             f'"1"={reg_str(f"{ext_id};{update_url}")}', "",
             f"[HKEY_LOCAL_MACHINE\\{base}\\NativeMessagingAllowlist]",
             f'"1"={reg_str(NATIVE_HOST)}', "",
             f"[HKEY_LOCAL_MACHINE\\{base}]",
             f'"ExtensionSettings"={reg_str(json.dumps(settings(ext_id, update_url), separators=(",", ":")))}',
             '"NativeMessagingUserLevelHosts"=dword:00000000',   # only the machine-wide host the agent registers
             ""]
    return "\r\n".join(lines)


def remove_file() -> str:
    lines = ["Windows Registry Editor Version 5.00", "", "; rollback: removes the DLP extension policies"]
    for base in BROWSERS.values():
        lines += [f"[-HKEY_LOCAL_MACHINE\\{base}\\ExtensionInstallForcelist]",
                  f"[-HKEY_LOCAL_MACHINE\\{base}\\NativeMessagingAllowlist]",
                  f"[HKEY_LOCAL_MACHINE\\{base}]", '"ExtensionSettings"=-', '"NativeMessagingUserLevelHosts"=-', ""]
    return "\r\n".join(lines)


def updates_xml(ext_id: str, version: str, crx_url: str) -> str:
    return ("<?xml version='1.0' encoding='UTF-8'?>\n"
            "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
            f"  <app appid='{ext_id}'>\n"
            f"    <updatecheck codebase='{crx_url}' version='{version}' />\n"
            "  </app>\n</gupdate>\n")


def intune(browser: str, ext_id: str, update_url: str) -> dict:
    vendor = {"chrome": "Google/Chrome", "edge": "Microsoft/Edge"}[browser]
    return {"note": "Settings catalog: search for these policy names; or use these values in a custom profile.",
            "policies": {
                "ExtensionInstallForcelist": [f"{ext_id};{update_url}"],
                "ExtensionSettings": settings(ext_id, update_url),
                "NativeMessagingAllowlist": [NATIVE_HOST],
                "NativeMessagingUserLevelHosts": False},
            "admx_area": vendor}


README = """DataWarden Browser Guard - enterprise deployment kit
Extension ID: {ext_id}    Version: {version}

1. Pack the extension with the private key that matches manifest.json (kept by the release owner, not in git):
     chrome.exe --pack-extension=<repo>\\extension --pack-extension-key=<private.pem>
   Code-sign / store the .crx like the agent binaries; publish it at:
     {crx_url}
2. Host updates.xml at:
     {update_url}
   (HTTPS, served as text/xml). Bump the version in manifest.json and updates.xml for every release.
3. Apply the policy to managed PCs - one of:
     - Group Policy: import chrome-policy.reg / edge-policy.reg through Group Policy Preferences > Registry,
       or use the Chrome/Edge ADMX templates with the values in intune-*.json;
     - Intune: Settings catalog (values in intune-chrome.json / intune-edge.json);
     - test PC only: reg import chrome-policy.reg (needs admin), then chrome://policy > Reload policies.
4. Check on a pilot PC: chrome://policy shows the four policies, chrome://extensions shows "DataWarden Browser Guard"
   as "Installed by your administrator", and the console's Agents tab shows the browser channel as active.
5. Rollback: reg import remove-policy.reg (or remove the GPO / Intune profile); browsers uninstall the extension.

Force-install from a self-hosted URL only works on managed devices (domain-joined, MDM-enrolled or enrolled in
Chrome Enterprise Core / Edge management). The native messaging host ({host}) is registered by the DLP agent
installer; the extension cannot inspect anything until the agent is installed.
Status: the kit files are generated and checked by tests; the policies have not yet been applied to a managed
test PC (needs the owner's approval and a managed test device).
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--update-url", required=True, help="HTTPS URL where updates.xml will be hosted")
    ap.add_argument("--crx-url", required=True, help="HTTPS URL where the packed .crx will be hosted")
    ap.add_argument("--out", type=Path, default=EXT.parent / "dist" / "extension-kit")
    a = ap.parse_args(argv)
    for u in (a.update_url, a.crx_url):
        if not u.startswith("https://"):
            raise SystemExit(f"use HTTPS: {u}")
    ext_id = (EXT / "KEY_ID.txt").read_text().strip()
    version = json.loads((EXT / "manifest.json").read_text())["version"]
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "updates.xml").write_text(updates_xml(ext_id, version, a.crx_url))
    for b in BROWSERS:
        # .reg files: UTF-16 LE with BOM is what regedit writes; it also accepts this ASCII form
        (a.out / f"{b}-policy.reg").write_text(reg_file(b, ext_id, a.update_url), newline="")
        (a.out / f"intune-{b}.json").write_text(json.dumps(intune(b, ext_id, a.update_url), indent=2))
    (a.out / "remove-policy.reg").write_text(remove_file(), newline="")
    (a.out / "README.txt").write_text(README.format(ext_id=ext_id, version=version, crx_url=a.crx_url,
                                                    update_url=a.update_url, host=NATIVE_HOST))
    print(f"kit written to {a.out} (extension {ext_id} v{version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
