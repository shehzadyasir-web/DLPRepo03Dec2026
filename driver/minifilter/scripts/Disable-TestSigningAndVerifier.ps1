#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
verifier /reset | Out-Null
bcdedit /set testsigning off | Out-Null
Write-Host 'Driver Verifier reset and testsigning disabled. Reboot to finish cleanup.'