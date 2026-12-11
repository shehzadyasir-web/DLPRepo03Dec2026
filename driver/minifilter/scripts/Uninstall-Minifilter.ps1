#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $InfName = 'dwusbflt.inf'
)

$ErrorActionPreference = 'Stop'
fltmc unload dwusbflt 2>$null
pnputil /delete-driver $InfName /uninstall /force
Write-Host 'dwusbflt unloaded and driver package removed.'