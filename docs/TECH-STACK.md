# DataWarden technology stack (pinned versions)

Authoritative version pins for CI, containers, and release builds as of the **`cursor/toolchain-upgrade`** branch (Dec 2026). Ranges live in `requirements*.txt`; exact pins in `requirements-lock.txt`, `console/package-lock.json`, and `go.sum`.

## Server (Python)

| Component | Version | Notes |
|-----------|---------|--------|
| Python (CI / Docker) | **3.13** | `python:3.13-slim-bookworm` image; GitHub Actions `setup-python` |
| Flask | 3.1.3 | |
| Werkzeug | 3.1.9 | |
| Gunicorn | 27.0.1 | WSGI production server |
| psycopg | 3.3.10 (+ binary, pool 3.3.4) | PostgreSQL |
| SQLite | built-in | Dev / single-node |
| cryptography | 51.0.1 | TLS, Fernet evidence, JWT crypto |
| PyJWT | 2.15.1 | |
| PyYAML | 6.0.4 | Policy bundles |
| Pillow | 13.0.0 | Image guardrails before OCR |
| google-re2 | 1.1.20261208 | Admin regex (linear time) |
| regex | 2026.12.10 | Fallback patterns |
| pycryptodome | 3.23.0 | Keccak / EIP-55 ETH wallet checksums |
| segno | 1.6.6 | MFA QR (optional) |
| **OCR / PDF** | Tesseract 5.x, poppler-utils | Subprocesses in `dlp/extract.py` |
| **SAML / OIDC tests** | signxml 5.4.0, lxml 6.2.1 | Test fixtures only |
| pytest | 9.2.0 | |
| playwright | 1.66.0 | Browser / extension E2E |
| reportlab | 5.1.3 | Synthetic PDFs in tests only |

## dlpd (Go service)

| Component | Version |
|-----------|---------|
| Go toolchain | **1.27.5** |
| github.com/lib/pq | 1.12.3 |
| github.com/mattn/go-sqlite3 | 1.14.55 |
| golang.org/x/crypto | 0.61.0 |
| github.com/fernet/fernet-go | 0.0.0-20240119011108-303da6aec611 |
| gopkg.in/yaml.v3 | 3.0.1 |

## Console (TypeScript / Node)

| Component | Version |
|-----------|---------|
| Node.js (CI) | **22.x** (Active LTS line; `engines`: `>=22`) |
| React / react-dom | **19.3.1** |
| react-router-dom | 7.18.7 |
| recharts | 3.11.3 |
| Vite | 8.4.2 |
| @vitejs/plugin-react | 6.3.1 |
| TypeScript | **5.9.3** (held on 5.x; TS 7 available but not required for build) |

Build: `(cd console && npm ci && npm run build)` → `dlp/web/dist/`.

## Windows endpoint agent (Go)

| Component | Version |
|-----------|---------|
| Go | **1.27.5** |
| golang.org/x/sys | 0.51.0 |
| Targets | windows/386, windows/amd64, windows/arm64 |
| Native clipboard | **dlp-clipguard** C++17, Win32, LLVM-MinGW static build (`agent/native/`, `agent/build.ps1`) |

## USB minifilter (Windows kernel)

| Component | Version / note |
|-----------|----------------|
| Language | C (WDK) |
| Toolset | **WindowsKernelModeDriver10.0** (VS 2022 + WDK) |
| Driver | `dwusbflt.sys` — Filter Manager, placeholder altitude **260500.5** |
| Lab validation | Test-signing, **Driver Verifier** (`/standard`), isolated VM scripts |
| Production | **EV code signing** + Microsoft Partner Center attestation / WHQL (blocked until owner approval) |

## Browser extension

| Component | Version |
|-----------|---------|
| JavaScript | ES modules, no bundler |
| Platform | **Chrome / Edge Manifest V3** |
| Native messaging | Go `dlp-agent` (`native-host`, clipguard) |

## Deploy / CI

| Component | Version |
|-----------|---------|
| Docker | `Dockerfile` multi-stage Python 3.13 slim |
| Compose / K8s | `docker/`, `k8s/` manifests (orchestration as documented in ops guides) |
| Terraform | Optional IaC samples in `deploy/` (provider versions per module) |
| GitHub Actions | `ubuntu-24.04`, `windows-2022`; checkout v4, setup-python v5, setup-go v5, setup-node v4 |
| PostgreSQL (CI service) | 16 |
| PowerShell | 5.1+ install/MSI scripts (`deploy/agent/`) |
| WiX | 5.0.2 (unsigned MSI in CI when no signing secret) |

## Policy constraints (unchanged)

No keystroke logging, face recognition, screen-photo detection, or watermarking in this codebase (PDPA alignment).