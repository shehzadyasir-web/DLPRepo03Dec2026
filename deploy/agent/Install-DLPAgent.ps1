<#
.SYNOPSIS
  Installs the DLP endpoint agent (picks the x86 or x64 build automatically).

.DESCRIPTION
  Run elevated, or deploy as SYSTEM with Intune (Win32 app), SCCM/MECM, or a GPO startup script.
  Put this script next to dlp-agent-x86.exe and dlp-agent-x64.exe, dlp-clipguard-x86.exe and dlp-clipguard-x64.exe
  (optional native clipboard / RDP component) and SHA256SUMS (agent\build.ps1 produces all of them).

  Install command for Intune / SCCM. Create an enrollment token in the console (Agents > Enrollment tokens:
  device group, number of uses, expiry). Each PC exchanges it for its own device credential at install:
    powershell.exe -ExecutionPolicy Bypass -File .\Install-DLPAgent.ps1 -Server https://dlp.corp.example `
        -EnrollToken dlpe_... -AdminGroups "ACME\Domain Admins","ACME\DLP-Admins"
  (-Token <shared ingest token> still works for labs, but the server refuses it when
   DLP_AGENT_REQUIRE_ENROLLMENT=1, the production default.)

  Uninstall command for Intune / SCCM (runs as SYSTEM, which is authorized - no code needed):
    "%ProgramFiles%\DLP Agent\dlp-agent.exe" uninstall

  Detection rule: file "%ProgramFiles%\DLP Agent\dlp-agent.exe" exists, or service "DLPAgent" exists.

.PARAMETER AdminGroups
  Groups that may stop / upgrade / uninstall the agent without an approval code (SYSTEM always can).
  Everyone else, including local administrators, needs a code approved by two people in the DLP console.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Server,
  [string] $EnrollToken,
  [string] $Token,
  [string] $ExtensionId,          # Chrome/Edge extension id allowed to talk to the native host
  [switch] $MonitorShares,        # watch mapped network drives (sync folders and printing are on by default)
  [string[]] $AdminGroups = @(),
  [string] $CAFile,
  [switch] $Enforcement,
  [int] $MaxContentMB = 20
)
$ErrorActionPreference = 'Stop'

if (-not $EnrollToken -and -not $Token) { throw 'Give -EnrollToken (recommended) or -Token.' }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run elevated (or deploy as SYSTEM).' }

# 64-bit Windows gets the x64 build even when this script runs in a 32-bit PowerShell host
$arch = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }
$exe = Join-Path $PSScriptRoot "dlp-agent-$arch.exe"
if (-not (Test-Path $exe)) { throw "missing $exe" }

# Optional native C++ component (desktop / RDP clipboard channel). `dlp-agent install` copies it next to the
# agent and starts it at logon (HKLM\...\Run "DLPClipGuard"); without it that channel is simply absent.
$clip = Join-Path $PSScriptRoot "dlp-clipguard-$arch.exe"
$files = @($exe) + @(if (Test-Path $clip) { $clip })

$sums = Join-Path $PSScriptRoot 'SHA256SUMS'
foreach ($f in $files) {
  $name = Split-Path $f -Leaf
  if (Test-Path $sums) {
    $want = (Get-Content $sums | Where-Object { $_ -match [regex]::Escape($name) }) -split '\s+' | Select-Object -First 1
    $have = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower()
    if (-not $want) { throw "$name is not listed in SHA256SUMS" }
    if ($want -ne $have) { throw "checksum mismatch for $f" }
  }
  $sig = Get-AuthenticodeSignature $f
  if ($sig.Status -ne 'Valid') { Write-Warning "$name is not code-signed ($($sig.Status)); sign it before production rollout." }
}
if (-not (Test-Path $clip)) { Write-Warning "dlp-clipguard-$arch.exe not in the package: the desktop / RDP clipboard channel will not be installed." }

$installed = Get-Service -Name DLPAgent -ErrorAction SilentlyContinue
$cliArgs = @()
if ($installed) {
  Write-Host 'DLP agent already installed - upgrading (allowed for SYSTEM / authorized IT groups only).'
  $cliArgs = @('upgrade')
} else {
  # secrets go via the environment, not the command line (process listings)
  if ($EnrollToken) { $env:DLPAGENT_ENROLL_TOKEN = $EnrollToken } else { $env:DLPAGENT_TOKEN = $Token }
  $cliArgs = @('install', '--server', $Server, '--max-content-mb', $MaxContentMB)
  if ($ExtensionId) { $cliArgs += @('--extension-id', $ExtensionId) }
  if ($MonitorShares) { $cliArgs += '--monitor-shares' }
  if ($AdminGroups.Count) { $cliArgs += @('--admin-groups', ($AdminGroups -join ',')) }
  if ($CAFile) { $cliArgs += @('--ca-file', $CAFile) }
  if ($Enforcement) { $cliArgs += '--enforcement' }
}
& $exe @cliArgs
$code = $LASTEXITCODE
Remove-Item Env:\DLPAGENT_TOKEN, Env:\DLPAGENT_ENROLL_TOKEN -ErrorAction SilentlyContinue
if ($code -ne 0) { throw "dlp-agent $($cliArgs[0]) failed with exit code $code" }
& "$env:ProgramFiles\DLP Agent\dlp-agent.exe" status
exit 0
