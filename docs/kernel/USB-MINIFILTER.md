# USB pre-write minifilter — build, VM test, and signing runbook

This document covers **Step 1 (driver + agent)** and **Step 2 (isolated VM harness)** for DataWarden’s
Windows USB filesystem minifilter strategy. Kernel parsing/OCR/regex are intentionally **out of scope**; the
driver holds I/O and asks the **Endpoint Agent** service for a verdict.

## Prerequisites

| Component | Notes |
|-----------|--------|
| Windows 11 or Windows Server 2022 **isolated VM** | No production data; snapshot before test-signing |
| Visual Studio 2022 | Desktop development with C++ |
| Windows SDK + **WDK** | Same build as the VM OS |
| DataWarden agent build | `dlp-agent.exe` installed as the protected service |
| Test USB stick | Small FAT32/exFAT volume for write tests |

## Driver package

```powershell
git clone <repo>
cd driver\minifilter
.\Build-Minifilter.ps1 -Configuration Release -Platform x64
```

Output: `bin\x64\Release\package\` containing `dwusbflt.sys`, `dwusbflt.inf`, and (when Inf2Cat is available)
`dwusbflt.cat`.

### Placeholder altitude

`dwusbflt.inf` sets altitude **`260500.5`** (Content Screener band). Replace with a **Microsoft-assigned**
altitude before production. See [Microsoft minifilter altitude request](https://learn.microsoft.com/windows-hardware/drivers/ifs/minifilter-altitude-request).

## Isolated VM: test-signing and Driver Verifier

**Guardrails:** scripts warn unless the computer name looks like a lab VM or `DWUSBFLT_ALLOW_HOST=1` is set.

```powershell
# Admin PowerShell
cd driver\minifilter\scripts
.\Enable-TestSigningAndVerifier.ps1 -PackageDir ..\bin\x64\Release\package
# Reboot
.\Install-Minifilter.ps1 -PackageDir ..\bin\x64\Release\package
fltmc instances
```

`Enable-TestSigningAndVerifier.ps1`:

- `bcdedit /set testsigning on`
- Creates a **local code-signing cert** and **test-signs** `.sys` / `.cat`
- `verifier /standard /driver dwusbflt.sys`

Cleanup:

```powershell
.\Uninstall-Minifilter.ps1
.\Disable-TestSigningAndVerifier.ps1
# Reboot
```

## Endpoint agent connection

1. Install the agent with enforcement enabled per your pilot policy.
2. Start the **DLPAgent** service.
3. Heartbeat **channels → usb_minifilter** should show `state: connected` only when `FilterConnectCommunicationPort` succeeds.

On connect and after each policy bundle install, the service pushes:

- **CONFIG** — service PID (self-exemption), scan timeout, fail-open vs fail-closed, default-deny-unlisted
- **DEVICE_LIST** — approved USB VID/PID/serial entries

If the minifilter is absent, state remains **`not_installed`** and removable-media monitoring uses the existing
**post-write polling** quarantine path (honest telemetry).

## Automated VM validation

```powershell
.\Test-MinifilterVM.ps1 -AgentExe "C:\Program Files\DataWarden Agent\dlp-agent.exe"
```

| Scenario | What it checks |
|----------|----------------|
| (a) | Unapproved USB write → **Access denied**, no file |
| (b) | Approved stick + PAN text → **blocked pre-write**, file not present |
| (c) | Clean payload → file remains |
| (d) | Sample write timing (compare with `fltmc unload dwusbflt`) |
| (e) | Restart DLPAgent service, sensitive write still blocked |
| (f) | `fltmc instances` + Driver Verifier query (altitude ordering vs AV/EDR) |

Review filter **altitude ordering** next to corporate AV/EDR minifilters manually; DataWarden’s placeholder
altitude must not conflict once finalized.

## AV / EDR coexistence checklist

- [ ] `fltmc` shows **DataWardenUsbFlt** only on removable volumes
- [ ] EDR minifilter remains higher/lower per vendor guidance; no crash loops in Event Viewer
- [ ] Driver Verifier **zero** bugs on dwusbflt after 30+ minutes of USB copy workload
- [ ] Agent `usb_minifilter` heartbeat stable across service restart
- [ ] Fail-closed policy: stop service → writes denied (when configured); fail-open → writes allowed with audit gap noted

## Production signing path (blocked until owner approval)

1. **EV code-signing certificate** on the publisher account  
2. **Hardware Lab Kit (HLK)** / attestation for `dwusbflt.sys`  
3. **Microsoft Partner Center** — submit `.cab`, receive Microsoft signature  
4. Replace test cert installs with **trusted** catalog distribution (Intune/SCCM/WDAC)  
5. Swap placeholder altitude for the **allocated** value and rebuild

Until that pipeline completes, treat pre-write USB enforcement as **Verified (isolated VM + test-signing only)** —
not production-ready.

## Linux / CI honesty

| Check | Where |
|-------|--------|
| Go protocol parity, policy routing, fail-mode logic | `cd agent && go test ./...` |
| `gofmt`, `go vet`, cross-compile Windows | CI agent job |
| WDK compile / kernel runtime | **Windows WDK VM only** |
| Full Step 2 VM script suite | **Isolated Windows VM** |

Do not claim kernel verification from Linux CI alone.