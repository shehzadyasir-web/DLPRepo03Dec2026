#requires -Version 5.1
#requires -RunAsAdministrator
<#
  ISOLATED TEST VM ONLY. Enables test-signing, creates a test code-signing cert,
  test-signs dwusbflt.sys + dwusbflt.cat, and enables Driver Verifier for dwusbflt.sys.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string] $PackageDir,
    [string] $CertName = 'DataWarden DwUsbFlt Test'
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -notmatch '^(DW|TEST|LAB)' -and -not $env:DWUSBFLT_ALLOW_HOST) {
    Write-Warning 'This script is for isolated VMs. Set DWUSBFLT_ALLOW_HOST=1 to override (not recommended).'
}

$sys = Join-Path $PackageDir 'dwusbflt.sys'
$cat = Join-Path $PackageDir 'dwusbflt.cat'
if (-not (Test-Path $sys)) { throw "Missing $sys" }

bcdedit /set testsigning on | Out-Null

$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$CertName" } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertName" `
        -CertStoreLocation Cert:\LocalMachine\My -HashAlgorithm sha256
}

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe not found (install Windows SDK).' }

& $signtool.Source sign /fd sha256 /a /v $sys
if (Test-Path $cat) { & $signtool.Source sign /fd sha256 /a /v $cat }

verifier /standard /driver dwusbflt.sys | Out-Null
Write-Host 'testsigning=on, driver signed, Driver Verifier enabled for dwusbflt.sys'
Write-Host 'Reboot the VM before installing the driver.'