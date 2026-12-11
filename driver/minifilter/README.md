# DataWarden USB minifilter (`dwusbflt.sys`)

Kernel-mode **filesystem minifilter** that attaches only to **USB / removable** storage volumes and blocks
prohibited operations **before** the filesystem completes the IRP. Content inspection stays in the
**DataWarden Endpoint Agent** Windows service over a **Filter Manager communication port**.

## Layout

| Path | Purpose |
|------|---------|
| `protocol.h` | Shared wire protocol (mirrored in `agent/minifilter_protocol.go`) |
| `dwusbflt.c` | `DriverEntry`, registration, unload |
| `instance.c` | `InstanceSetup`, `IOCTL_STORAGE_QUERY_PROPERTY` USB/removable gate |
| `callbacks.c` | `IRP_MJ_CREATE` / `WRITE` / `SET_INFORMATION` / `CLEANUP` pre-ops |
| `scan.c` | `FltSendMessage` content scans at `PASSIVE_LEVEL` |
| `devicecache.c` | Allow/deny USB device cache |
| `comm.c` | `FltCreateCommunicationPort` (SYSTEM-only SDDL, single connection) |
| `dwusbflt.inf` | Installation INF (**placeholder altitude `260500.5`**) |
| `Build-Minifilter.ps1` | MSBuild + Inf2Cat packaging |
| `scripts/` | Isolated VM test-signing, install, automated validation |

## Altitude (placeholder)

The INF uses **`260500.5`** in the documented **Content Screener** range (`260000`–`269999`). This is a
**placeholder** for development VMs only. Before any production pilot:

1. Request a **Microsoft-assigned minifilter altitude** (Filter Manager altitude allocation).
2. Update `dwusbflt.inf` and rebuild/sign the driver package.

## Build (Windows + WDK)

```powershell
cd driver\minifilter
.\Build-Minifilter.ps1 -Configuration Release -Platform x64
```

Requires **Visual Studio 2022**, **Windows SDK**, and **WDK** with the kernel mode build tools.

**Linux CI** does not compile this driver; validation here is limited to protocol parity (`go test` in `agent/`)
and static review.

## Isolated VM testing (Step 2)

See [`docs/kernel/USB-MINIFILTER.md`](../../docs/kernel/USB-MINIFILTER.md) for the full runbook. Short path:

1. `scripts\Enable-TestSigningAndVerifier.ps1 -PackageDir .\bin\x64\Release\package` → reboot
2. `scripts\Install-Minifilter.ps1 -PackageDir ...`
3. Install/start **DataWarden Endpoint Agent** (service)
4. `scripts\Test-MinifilterVM.ps1`

Teardown: `scripts\Uninstall-Minifilter.ps1` and `scripts\Disable-TestSigningAndVerifier.ps1`.

## Agent integration

The Go agent connects to `\\DataWardenUsbFltPort`, answers scan requests with **ALLOW/BLOCK**, and pushes
USB allow/deny lists plus timeout/fail-mode on connect and policy reload. When the driver is not installed,
the agent keeps the existing **post-write polling** path and reports `usb_minifilter.state = not_installed`.