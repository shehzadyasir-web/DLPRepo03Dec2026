<#
.SYNOPSIS
  Builds DLP-Agent.msi with WiX v4 (unsigned). Optional Authenticode when CODESIGN_PFX_PATH is set.
#>
param(
  [string] $AgentDir = (Join-Path $PSScriptRoot '..' | Resolve-Path),
  [string] $OutDir = (Join-Path $PSScriptRoot 'out')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$dist = Join-Path $AgentDir 'agent\dist'
if (-not (Test-Path (Join-Path $dist 'dlp-agent-x64.exe'))) {
  throw "Build Windows agents first: pushd agent; go build -o dist/dlp-agent-x64.exe .; popd"
}
$stage = Join-Path $env:TEMP "dlp-msi-stage"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
foreach ($name in @('dlp-agent-x86.exe','dlp-agent-x64.exe','dlp-clipguard-x86.exe','dlp-clipguard-x64.exe','SHA256SUMS')) {
  $src = Join-Path $dist $name
  if (Test-Path $src) { Copy-Item $src $stage }
}
Copy-Item (Join-Path $AgentDir 'deploy\agent\Install-DLPAgent.ps1') $stage
dotnet tool install --global wix --version 5.0.2 2>$null
$wix = (Get-Command wix -ErrorAction SilentlyContinue)
if (-not $wix) { throw 'Install WiX: dotnet tool install --global wix' }
Push-Location $PSScriptRoot
& wix build Product.wxs -d AgentSource=$stage -o (Join-Path $OutDir 'DLP-Agent.msi')
Pop-Location
$msi = Join-Path $OutDir 'DLP-Agent.msi'
if ($env:CODESIGN_PFX_PATH -and (Test-Path $env:CODESIGN_PFX_PATH)) {
  $pwd = $env:CODESIGN_PASSWORD
  if (-not $pwd) { throw 'CODESIGN_PASSWORD required with CODESIGN_PFX_PATH' }
  & signtool sign /f $env:CODESIGN_PFX_PATH /p $pwd /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d "DLP Endpoint Agent" $msi
  Write-Host "Signed $msi"
} else {
  Write-Host "Skipped Authenticode (no CODESIGN_PFX_PATH)"
}
Write-Host "MSI: $msi"