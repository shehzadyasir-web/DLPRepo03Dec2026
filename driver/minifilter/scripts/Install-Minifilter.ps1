#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string] $PackageDir
)

$ErrorActionPreference = 'Stop'
$inf = Join-Path $PackageDir 'dwusbflt.inf'
if (-not (Test-Path $inf)) { throw "Missing $inf" }

pnputil /add-driver $inf /install
fltmc load dwusbflt
fltmc instances
Write-Host 'dwusbflt loaded. Confirm a DataWardenUsbFlt instance appears on removable USB volumes.'