# Technology decisions

Rule applied: keep what already meets the requirement, and add a technology only where it closes a demonstrated gap.

| Component | Existing | Recommended | Reason | Dependencies | Migration effort | Validation |
|---|---|---|---|---|---|---|
| Endpoint agent (Windows service) | Go, standard library only | **Keep Go** | One static .exe for x86 and x64 with no runtime. Memory-safe parsing. Cross-compiles and unit-tests on any CI. C#/.NET would add the .NET runtime and Windows-only builds for little gain. Rust is equally suitable but would be a rewrite. | Go 1.27 toolchain (build only; windows/386 still a first-class port) | None | `go test` (386 and amd64), `go vet` for windows/386 and amd64, live tests against the server |
| Pre-write file interception | **Step 1:** `driver/minifilter/` (`dwusbflt.sys`) + agent port client; post-write polling remains fallback | **C kernel minifilter (Filter Manager)** through production signing | The only supported way to stop a write before it completes. Parsing and inspection stay in user mode. Sources and isolated-VM harness exist; **production** still needs Microsoft-assigned altitude, EV signing, and attestation. | WDK, **EV certificate and Microsoft attestation signing**, HLK testing | High, **blocked** (signing) | `docs/kernel/USB-MINIFILTER.md`, Driver Verifier on test VMs |
| Device control (block unapproved USB before mount) | None | **Use Defender for Endpoint Device Control / Intune** policies driven by our approved-device list | It is built into Windows and already signed. Writing our own would need a driver. | Intune/Defender licence | Low (export list) | Pilot on a test VM |
| Browser / paste / AI prompt interception | Chrome/Edge MV3 extension + native-messaging host in the Go agent | **Keep** | Industry pattern. Inspection runs in the agent's local detectors, so it works offline. | Chrome/Edge enterprise policy to force-install | Medium | Playwright with Chrome for Testing |
| macOS agent | None | Swift / ObjC for Endpoint Security and System Extension; reuse Go core via cgo or a sidecar | ES framework entitlements require Apple approval | Apple Developer ID, ES entitlement | High, **not started** | — |
| Backend | Python 3.13 / Flask / PostgreSQL or SQLite | **Keep** | Meets current scale. Detection engine and policy are shared across all channels. | See Build inventory | None | pytest on both DBs |
| Console UI | **Default:** React SPA (`console/` → Vite build → `dlp/web/dist/`). **Fallback:** vanilla JS in `dlp/web/` (`app.js`, strict CSP) when `DLP_LEGACY_CONSOLE=1` or React dist is missing | **Keep React as default**; retain legacy for regression / CSP-only pilots | Flask serves `dlp/web/dist` when `index.html` is present (`dlp/app.py`); CI commits the built dist. Legacy console remains one env flag away. | Node 22+ for builds only | Low (ongoing) | Playwright e2e (`DLP_LEGACY_CONSOLE` for legacy path) |
| OCR | **Tesseract 5 (Apache-2.0), server-side**, subprocess with timeout and memory limits | **Keep** | Keeps image parsing off the endpoint and out of the web process. | `tesseract-ocr` in the server image | Low — **done** | `tests/test_extract.py`, `docs/ACCURACY.md` |
| PDF text | **pdftotext (poppler), server-side, sandboxed subprocess** | **Keep** | Common DLP gap closed for text-layer and scanned PDFs. | poppler-utils | Low — **done** | `tests/test_extract.py`, `docs/ACCURACY.md` |
| ML classification | None for enforcement | **Not adopted for enforcement.** scikit-learn offline evaluation only | Measured baseline did not beat rules on held-out data; rule fixes closed the measured gap. | — | — | `scripts/measure_accuracy.py` → ACCURACY.md |
| Agent updates | Ed25519-signed manifest + SHA-256, release rings, rollback binary | **Keep** | Must not trust TLS alone for code delivery | Signing key in secret manager | Medium — **done** | `tests/test_agent_update.py`, Go rollback tests |

## Build inventory

Pinned versions for CI, containers, and release builds after the **`cursor/toolchain-upgrade`** pass (Dec 2026). Open ranges live in `requirements*.txt`; exact pins in `requirements-lock.txt`, `console/package-lock.json`, and `go.sum`.

### Server (Python / Flask)

| Item | Version |
|------|---------|
| Python (CI, Dockerfile) | **3.13** (`python:3.13-slim-bookworm`) |
| Flask | 3.1.3 |
| Werkzeug | 3.1.9 |
| Gunicorn | 27.0.1 |
| psycopg (+ binary, pool) | 3.3.10 / 3.3.4 |
| PostgreSQL (CI service) | 16 |
| SQLite | stdlib (dev / single-node) |
| cryptography | 51.0.1 |
| PyJWT | 2.15.1 |
| PyYAML | 6.0.4 |
| Pillow | 13.0.0 |
| google-re2 | 1.1.20261208 |
| regex | 2026.12.10 |
| pycryptodome | 3.23.0 (ETH EIP-55 Keccak) |
| segno | 1.6.6 |
| Tesseract / poppler | OS packages in image (OCR/PDF subprocesses) |
| signxml / lxml | 5.4.0 / 6.2.1 (SAML test fixtures) |
| pytest | 9.2.0 |
| playwright | 1.66.0 |
| reportlab | 5.1.3 (synthetic PDFs in tests) |

SAML/OIDC runtime uses `cryptography` + app code; full IdP integration is environment-specific.

### dlpd (Go)

| Item | Version |
|------|---------|
| Go | **1.27.5** |
| github.com/lib/pq | 1.12.3 |
| github.com/mattn/go-sqlite3 | 1.14.55 |
| golang.org/x/crypto | 0.61.0 |
| github.com/fernet/fernet-go | 0.0.0-20240119011108-303da6aec611 |
| gopkg.in/yaml.v3 | 3.0.1 |

### Console (`console/` → `dlp/web/dist/`)

| Item | Version |
|------|---------|
| Node.js (CI build) | **22.x** (`engines` in `package.json`: `>=22`) |
| React / react-dom | 19.3.1 |
| react-router-dom | 7.18.7 |
| recharts | 3.11.3 |
| Vite | 8.4.2 |
| @vitejs/plugin-react | 6.3.1 |
| TypeScript | **5.9.3** (5.x line; TS 7 not required for build) |

Build: `(cd console && npm ci && npm run build)`.

### Legacy console static assets (`dlp/web/`)

Vanilla JS (`app.js`, `app.css`), no bundler; served when `DLP_LEGACY_CONSOLE=1` or React `dist` is absent.

### Windows endpoint agent (`agent/`)

| Item | Version |
|------|---------|
| Go | **1.27.5** |
| golang.org/x/sys | 0.51.0 |
| Targets | windows/386, windows/amd64, windows/arm64 |
| Native clipboard | **dlp-clipguard** — C++17, Win32, LLVM-MinGW (`agent/native/`, `build.ps1` / `build.sh`) |

### USB minifilter (`driver/minifilter/`)

| Item | Version / note |
|------|----------------|
| C sources | `dwusbflt.sys` (Filter Manager) |
| MSBuild toolset | **WindowsKernelModeDriver10.0** (VS 2022 + WDK) |
| Placeholder altitude | 260500.5 (replace before production) |
| Lab | Test-signing, Driver Verifier, scripts under `driver/minifilter/scripts/` |
| Production | EV signing + Microsoft attestation / WHQL (**blocked** until owner approval) |

### Browser extension (`extension/`)

JavaScript, Manifest V3 (Chrome/Edge); native messaging to Go agent.

### Deploy / CI

| Item | Version |
|------|---------|
| Docker | `Dockerfile` on Python 3.13 slim |
| Docker Compose | `docker/` (lab stacks) |
| Kubernetes | `deploy/k8s/` manifests |
| Terraform | samples in `deploy/` (provider pins per module) |
| GitHub Actions | `ubuntu-24.04`, `windows-2022`; `actions/checkout@v6` (SHA-256 object format), `setup-python@v6`, `setup-go@v6`, `setup-node@v6`, `upload-artifact@v6` |
| PowerShell | 5.1+ (`deploy/agent/Install-DLPAgent.ps1`, minifilter VM scripts) |
| WiX | 5.0.2 (MSI in CI when toolchain present; Authenticode optional via secrets) |

### Policy constraints (unchanged)

No keystroke logging, face recognition, screen-photo detection, or watermarking in this codebase (PDPA alignment).
