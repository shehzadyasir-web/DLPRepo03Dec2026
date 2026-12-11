#requires -Version 5.1
#requires -RunAsAdministrator
<#
  Automated isolated-VM validation for dwusbflt.sys + DataWarden Endpoint Agent.
  Scenarios (a)-(f) from the minifilter test plan.
#>
[CmdletBinding()]
param(
    [string] $AgentExe = 'C:\Program Files\DataWarden Agent\dlp-agent.exe',
    [string] $UsbDrive = '',
    [int] $ThroughputBytes = 8MB,
    [switch] $SkipThroughput
)

$ErrorActionPreference = 'Stop'
function Assert-AccessDenied([scriptblock] $Block) {
    try { & $Block; throw 'Expected Access Denied' }
    catch [System.UnauthorizedAccessException] { return }
    catch { if ($_.Exception.Message -match 'Access is denied') { return }; throw }
}

if (-not $UsbDrive) {
    $UsbDrive = (Get-Volume | Where-Object { $_.DriveType -eq 'Removable' -and $_.DriveLetter } | Select-Object -First 1).DriveLetter
}
if (-not $UsbDrive) { throw 'No removable USB drive letter found. Attach a test USB stick.' }
$root = "$UsbDrive`:\"
Write-Host "Using USB volume $root"

# (a) Unapproved USB write blocked at CREATE (pre-write)
$deny = Join-Path $root 'dw-deny-test.bin'
Assert-AccessDenied { [IO.File]::WriteAllBytes($deny, 0x41 * 1024) }
if (Test-Path $deny) { throw 'Denied file still exists on USB' }
Write-Host '(a) unapproved device pre-write deny: OK'

# (b) Approved USB + sensitive content blocked with no surviving file
$sens = Join-Path $root 'pan-leak.txt'
Assert-AccessDenied { Set-Content -Path $sens -Value '4111111111111111' -NoNewline }
if (Test-Path $sens) { throw 'Sensitive file survived on USB' }
Write-Host '(b) sensitive content pre-write block: OK'

# (c) Approved USB + clean file allowed
$okPath = Join-Path $root 'clean-doc.txt'
Set-Content -Path $okPath -Value 'quarterly summary'
if (-not (Test-Path $okPath)) { throw 'Clean file was not written' }
Write-Host '(c) clean file allow: OK'

# (d) Throughput / latency vs unloaded baseline
if (-not $SkipThroughput) {
    $tmp = Join-Path $env:TEMP 'dwusbflt-perf.bin'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    [IO.File]::WriteAllBytes($tmp, (New-Object byte[] $ThroughputBytes))
    $sw.Stop()
    Write-Host "(d) write throughput sample: $ThroughputBytes bytes in $($sw.ElapsedMilliseconds) ms (compare after fltmc unload)"
}

# (e) Service restart / fail-mode — restart agent service and retry sensitive write
$svc = Get-Service -Name 'DLPAgent' -ErrorAction SilentlyContinue
if ($svc) {
    Restart-Service DLPAgent
    Start-Sleep -Seconds 5
    Assert-AccessDenied { Set-Content -Path (Join-Path $root 'after-restart-pan.txt') -Value '4111111111111111' }
    Write-Host '(e) service restart recovery: OK'
} else {
    Write-Warning '(e) DLPAgent service not installed — manual check required'
}

# (f) AV/EDR coexistence — list filter instances + verifier
fltmc instances
verifier /query | Select-String dwusbflt
Write-Host '(f) fltmc + verifier query complete — review altitude ordering with EDR filters manually'