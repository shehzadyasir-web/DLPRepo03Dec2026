#requires -Version 5.1
<#
.SYNOPSIS
  Builds dwusbflt.sys with MSBuild + WDK and generates dwusbflt.cat via Inf2Cat.
.PARAMETER Configuration
  Debug or Release (default Release).
.PARAMETER Platform
  x64, ARM64, or Win32 (default x64).
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [ValidateSet('x64', 'ARM64', 'Win32')]
    [string] $Platform = 'x64'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$proj = Join-Path $here 'dwusbflt.vcxproj'
$outDir = Join-Path $here "bin\$Platform\$Configuration"
$staging = Join-Path $outDir 'package'
New-Item -ItemType Directory -Force -Path $staging | Out-Null

$msbuild = @(
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $msbuild) {
    throw 'MSBuild not found. Install Visual Studio 2022 + WDK.'
}

& $msbuild $proj /t:Build /p:Configuration=$Configuration /p:Platform=$Platform /m
$sys = Get-ChildItem -Path $outDir -Recurse -Filter 'dwusbflt.sys' | Select-Object -First 1
if (-not $sys) {
    throw "dwusbflt.sys not produced under $outDir"
}
Copy-Item $sys.FullName (Join-Path $staging 'dwusbflt.sys') -Force
Copy-Item (Join-Path $here 'dwusbflt.inf') (Join-Path $staging 'dwusbflt.inf') -Force

$inf2cat = @(
    "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\inf2cat.exe"
) | ForEach-Object { Resolve-Path $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
if ($inf2cat) {
    & $inf2cat.Source '$staging' /os:10_X64 /driver:$staging'
    Write-Host "Catalog: $(Join-Path $staging 'dwusbflt.cat')"
} else {
    Write-Warning 'Inf2Cat not found; .cat was not generated.'
}
Write-Host "Package ready in $staging"