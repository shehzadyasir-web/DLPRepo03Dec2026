# Windows MSI packaging (Phase 1)

The endpoint agent can be packaged as a per-machine **WiX v4** MSI that drops binaries under `Program Files\DLP Agent\` alongside `Install-DLPAgent.ps1` and `SHA256SUMS`.

## Build (unsigned, no certificate)

On a Windows build host with Go, .NET SDK, and agent binaries in `agent/dist/`:

```powershell
cd deploy\agent\msi
.\build.ps1
```

Output: `deploy/agent/msi/out/DLP-Agent.msi` (unsigned).

## Authenticode (optional)

When an EV or standard code-signing certificate is available:

```powershell
$env:CODESIGN_PFX_PATH = 'C:\secrets\dlp-codesign.pfx'
$env:CODESIGN_PASSWORD = '***'
.\build.ps1
```

CI uses the same variables from GitHub Actions secrets `CODESIGN_PFX_BASE64` and `CODESIGN_PASSWORD`; when absent, the job builds an unsigned MSI only.

## Install

MSI lays down files only. Register the Windows service with enrollment (recommended):

```powershell
& "${env:ProgramFiles}\DLP Agent\Install-DLPAgent.ps1" `
  -Server https://dlp.corp.example -EnrollToken dlpe_... -CAFile C:\path\device-ca.pem
```

For **device mTLS**, provision certificates per [DEVICE-IDENTITY.md](DEVICE-IDENTITY.md) before setting `DLP_DEVICE_MTLS=pilot` on the server.

## Intune

Use the MSI as a Win32 app **content file**, detection rule on `%ProgramFiles%\DLP Agent\dlp-agent.exe`, and a required post-install script that runs `Install-DLPAgent.ps1` with your enrollment token property.