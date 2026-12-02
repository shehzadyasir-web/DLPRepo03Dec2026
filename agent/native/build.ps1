<#
.SYNOPSIS
  Builds the native C++ clipboard / RDP component: dist\dlp-clipguard-x86.exe and dlp-clipguard-x64.exe.
.DESCRIPTION
  Toolchain: LLVM-MinGW (winget install MartinStorsjo.LLVM-MinGW.UCRT), static, no runtime DLLs.
  Code-sign both executables (signtool sign /fd sha256 /tr <tsa> ...) before any rollout, like dlp-agent-*.exe.
  Appends their hashes to dist\SHA256SUMS (existing lines for other files are kept).
#>
param([string] $Version = '1.0.0', [string] $Out = (Join-Path $PSScriptRoot '..\dist'))
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'clipguard.cpp'
New-Item -ItemType Directory -Force $Out | Out-Null
$targets = @{ 'x64' = 'x86_64-w64-mingw32-clang++'; 'x86' = 'i686-w64-mingw32-clang++' }
foreach ($arch in 'x64', 'x86') {
  $cxx = (Get-Command $targets[$arch] -ErrorAction SilentlyContinue).Source
  if (-not $cxx) { throw "$($targets[$arch]) not found - install LLVM-MinGW and open a new shell" }
  $exe = Join-Path $Out "dlp-clipguard-$arch.exe"
  & $cxx -std=c++17 -O2 -Wall -Wextra -Werror -municode -mwindows -static -s `
      "-DCLIPGUARD_VERSION_RAW=$Version" -o $exe $src -luser32 -lwtsapi32 -ladvapi32 -lshell32 -lgdi32
  if ($LASTEXITCODE -ne 0) { throw "build failed for $arch" }
  Write-Host "built $exe"
}
$sums = Join-Path $Out 'SHA256SUMS'
$keep = if (Test-Path $sums) { Get-Content $sums | Where-Object { $_ -notmatch 'dlp-clipguard-' } } else { @() }
$new = foreach ($arch in 'x86', 'x64') {
  $f = Join-Path $Out "dlp-clipguard-$arch.exe"
  "$((Get-FileHash -Algorithm SHA256 $f).Hash.ToLower())  dlp-clipguard-$arch.exe"
}
# LF line endings, like the sha256sum output build.sh writes
[IO.File]::WriteAllText($sums, ((@($keep) + $new) -join "`n") + "`n")
