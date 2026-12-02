<#
.SYNOPSIS
  Windows build of the endpoint agent package (equivalent of build.sh, plus the native C++ component).
.DESCRIPTION
  dist\dlp-agent-x86.exe, dlp-agent-x64.exe, dlp-agent-arm64.exe   Go agent (service, user helper, native host)
  dist\dlp-clipguard-x86.exe, dlp-clipguard-x64.exe                  C++ clipboard / RDP component (native\build.ps1)
  dist\SHA256SUMS
  Needs Go on PATH and, for the native component, LLVM-MinGW on PATH (-SkipNative to build only the Go agent).
  The ARM64 agent (Windows 11 on ARM) uses dlp-clipguard-x64.exe, which Windows runs under x64 emulation;
  -SkipArm64 leaves it out. The ARM64 build compiles and passes go vet but has not been run on ARM hardware.
  Code-sign every executable before deployment.
#>
param([string] $Version = '1.2.0', [switch] $SkipNative, [switch] $SkipArm64)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
  New-Item -ItemType Directory -Force dist | Out-Null
  $env:CGO_ENABLED = '0'; $env:GOOS = 'windows'
  $arches = @(@('386', 'x86'), @('amd64', 'x64'))
  if (-not $SkipArm64) { $arches += , @('arm64', 'arm64') }
  foreach ($a in $arches) {
    $env:GOARCH = $a[0]
    go build -trimpath -ldflags "-s -w -X main.Version=$Version" -o "dist\dlp-agent-$($a[1]).exe" .
    if ($LASTEXITCODE -ne 0) { throw "go build failed for $($a[0])" }
  }
  Remove-Item Env:\GOOS, Env:\GOARCH
  $lines = foreach ($a in $arches) {
    $n = $a[1]
    "$((Get-FileHash -Algorithm SHA256 "dist\dlp-agent-$n.exe").Hash.ToLower())  dlp-agent-$n.exe"
  }
  [IO.File]::WriteAllText((Join-Path $PWD 'dist\SHA256SUMS'), ($lines -join "`n") + "`n")
  if (-not $SkipNative) { & (Join-Path $PSScriptRoot 'native\build.ps1') -Version $Version }
  Get-Content dist\SHA256SUMS
} finally { Pop-Location }
