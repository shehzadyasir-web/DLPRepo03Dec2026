# Market benchmark: endpoint DLP (researched 2026-11-26)

Sources are the vendors' official documentation and data sheets unless marked otherwise. Third-party
reviews (dope.security, Nightfall's competitor pages) are vendor-adjacent and were used only for orientation;
nothing below depends on them alone. Statements describe what the documentation claims, not independent tests.

## How each product delivers coverage

| Product | Endpoint agent | Browser extension | Gateways / proxy / API | Offline behavior (documented) |
|---|---|---|---|---|
| **Microsoft Purview** | Built into Windows 10/11 and macOS. Activities: upload to cloud, USB copy, print, clipboard, network share, Bluetooth, unallowed apps. Actions: audit / block with override / block. OCR on images when enabled. | Purview extension for Chrome (Windows); Edge is native. Unallowed browsers are blocked and redirected to Edge. | Exchange, SharePoint, Teams, Defender for Cloud Apps | Existing policy keeps applying to existing files. New files and policy updates wait for connectivity. |
| **Forcepoint DLP** | Windows: all destination channels (web, print, email, removable, LAN, applications, clipboard). Mac: all except clipboard. Print channel works with physical printer drivers, not print-to-file/PDF. | MV3 browser extension; Outlook add-in | Web and email gateways, CASB | Endpoint HTTP(S) monitored off-network |
| **Symantec (Broadcom) DLP** | Removable storage (MSC, MTP), CD/DVD, print/fax, network share, clipboard, HTTP/HTTPS/FTP, application file access, cloud-storage apps. Settings can differ on vs off the corporate network. | — | Network Monitor/Prevent, cloud | Separate off-network monitoring settings |
| **Netskope** | Endpoint DLP is an add-on to the Netskope Client. Device control plus content control for USB, printers, Bluetooth and network shares. Printer content control depends on the Microsoft Print to PDF driver. User coaching with justify/cancel. Events record policy version and "action enforced". | — | Cloud inspection (inline proxy, API) | Events flagged "offline event" |
| **Zscaler** | Endpoint DLP inside Client Connector. Four resource channels: printing, removable storage, network share, personal cloud-storage sync. | — | ZIA inline proxy, SaaS API, email via smarthost | Rules enforced without connectivity; incidents uploaded on reconnect |
| **Proofpoint** | **User-mode** agent, shared with insider-threat management. USB, print, cloud sync. | ZenWeb (Chromium) extension, used together with the agent, for web uploads and GenAI prompt blocking | Email DLP, CASB | — |
| **Digital Guardian (Fortra)** | **Kernel-level** agent for Windows, macOS and Linux. Email, cloud storage, removable media, print, FTP. Markets tamper resistance. | — | Network appliance | Protection online or offline |
| **Trellix DLP** | Clipboard, cloud apps, email, network shares, printers, **screenshots**, web posts, removable storage, application file access. Clipboard/print/screenshot/web are Windows-only. Justification requests. OCR on Windows. | Chrome support listed | DLP Network Prevent via email and web gateways | — |
| **Nightfall** | Windows and macOS agent: clipboard, USB, print, cloud-sync folders, screen capture, desktop apps. ML/LLM detectors. | Chrome/Firefox/Safari/Edge plugin: prompts, pastes, uploads | SaaS APIs, email | — |
| **Cyberhaven** | Endpoint sensor (Windows, macOS, Linux) with data **lineage**: tracks a copy or paste back to its source file. | Extension; standalone extension released 2026 | SaaS connectors | — |

## Lessons for our solution (adopted vs not)

| Finding | What we do |
|---|---|
| Every leader that blocks uploads, pastes or AI prompts **before submission** does it with a **browser extension** paired with the agent (Purview, Forcepoint MV3, Proofpoint ZenWeb, Nightfall, Cyberhaven). A user-mode agent alone can't see inside the browser. | **Adopted.** We built an MV3 extension and a native-messaging host in the agent. It applies local policy before submit. |
| Cached policy is enforced offline (Zscaler; Purview partially). | **Adopted.** The agent now uses a signed policy bundle plus local detectors. |
| User coaching: block-with-override, justification (Purview, Netskope, Trellix). | **Adopted** in the browser (warn / justify / override / block). On USB, `warn` and `block_override` are available; justification text is browser-only (see AGENT.md). |
| Network shares, printing and cloud-sync as distinct channels (Zscaler, Netskope). | **Adopted.** Network-share and cloud-sync monitoring work after the write. Print-job auditing is metadata only. |
| Events carry policy version, enforced action and an offline flag (Netskope). | **Adopted.** Incidents record `outcome`, `policy_version` and `offline`. |
| Kernel agents (Digital Guardian) intercept writes before completion; user-mode agents (Proofpoint) trade that for stability. | **We stay user-mode.** "Removed after write" is labeled honestly. A minifilter is listed as a blocked dependency (needs Microsoft attestation signing). |
| OCR on endpoint (Trellix, Purview). | **Partly adopted.** OCR and PDF extraction run **server-side** (Tesseract, pdftotext) in sandboxed child processes, so hostile files are never parsed in the agent. The agent sends PDFs/images up to 5 MB. |
| Signed agent updates with staged rings (all enterprise agents). | **Adopted.** Ed25519-signed manifests, pilot/broad rings, two-person promotion, automatic local rollback, signed fleet rollback. |
| Data lineage (Cyberhaven). | **Not adopted.** It needs per-process file-access tracing; out of scope. |
| ML/LLM detectors (Nightfall, Proofpoint). | **Not adopted.** Rules met the measured corpus targets (see ACCURACY.md); ML is kept as an optional fallback only where a gap was measured. |

## Sources

- Microsoft Learn, *Learn about Endpoint DLP*: https://learn.microsoft.com/purview/endpoint-dlp-learn-about
- Microsoft Learn, *Purview extension for Chrome*: https://learn.microsoft.com/en-us/purview/dlp-chrome-learn-about
- Microsoft Tech Community, *Common questions on Endpoint DLP* (offline behavior): https://techcommunity.microsoft.com/t5/security-compliance-and-identity/common-questions-on-microsoft-purview-data-loss-prevention-for/ba-p/3732610
- Forcepoint, *Selecting endpoint destination channels*: https://help.forcepoint.com/dlp/10/dlphelp/D4D53F72-6D36-4D3A-8219-8D8F761E6685.html
- Forcepoint F1E release notes v26 (MV3 extension, print channel): https://help.forcepoint.com/F1E/en-us/v26/ep_release_notes/7F272842-E89A-4202-8CA9-2E8ED83B4581.html
- Broadcom KB 174103, *Enable monitoring settings for the Symantec DLP Endpoint Agent*: https://knowledge.broadcom.com/external/article/174103/enable-monitoring-settings-for-the-syman.html
- Broadcom, *DLP for Endpoint* brief: https://docs.broadcom.com/doc/data-loss-prevention-for-endpoint-en
- Netskope, *Endpoint DLP*: https://docs.netskope.com/en/endpoint-data-loss-prevention.html
- Netskope, *About Endpoint Events*: https://docs.netskope.com/en/about-endpoint-events/
- Zscaler, *Configuring Endpoint DLP policy rules*: https://help.zscaler.com/zia/configuring-endpoint-dlp-policy-rules
- Zscaler, *Endpoint DLP integration with Client Connector*: https://help.zscaler.com/zscaler-client-connector/zscaler-endpoint-data-loss-prevention-dlp-integration-zscaler-client-connector
- Proofpoint, *Endpoint agent avoids IT outages* (user mode): https://www.proofpoint.com/us/blog/information-protection/endpoint-agent-avoids-it-security-outages
- Proofpoint, *ZenWeb browser extension*: https://docs.public.analyze.proofpoint.com/zenweb/zenweb_extension.htm
- Fortra, *Digital Guardian for Windows* data sheet: https://static.fortra.com/digital-guardian/pdfs/datasheets/fta-dg-dg-for-windows-ds.pdf
- Trellix, *DLP Endpoint key features*: https://docs-dr.trellix.com/data-and-email/docs/key-features-13
- Trellix blog, June 2025 release (endpoint OCR): https://www.trellix.com/blogs/platform/new-trellix-dlp-endpoint-release-enhances-data-security-on-windows-and-macos/
- Nightfall, *Browser and endpoint DLP*: https://www.nightfall.ai/integrations/browser-dlp-and-endpoint-dlp
- Cyberhaven, *How it works*: https://cyberhaven.com/product/how-it-works
- Cyberhaven, *Standalone browser extension*: https://www.cyberhaven.com/blog/standalone-browser-extension

## Technology evidence (what is confirmed vs not)

| Vendor | Confirmed by the vendor | Not confirmed (not used as fact) |
|---|---|---|
| Digital Guardian | Kernel-level agent | Implementation language |
| Proofpoint | User-mode agent | Language |
| Netskope | Printer content control depends on the Print to PDF driver | Engine internals |
| Others | Agent architecture details are not published | Job-posting-based stack guesses are deliberately excluded |
