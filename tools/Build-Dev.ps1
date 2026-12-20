[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Runtime,
    [switch] $TestInstaller
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$archive = (Resolve-Path -LiteralPath $Runtime).Path
$output = Join-Path $repo 'artifacts\dev'
$setup = Join-Path $output 'FLURUX-0.9.1-dev-Setup-x64.exe'
Push-Location -LiteralPath $repo
try {
    & .\tools\Build-M1.ps1
    & .\packaging\build_dev.cmd $archive $setup
    if ($LASTEXITCODE -ne 0) { throw "Dev setup failed ($LASTEXITCODE)" }
    if ($TestInstaller) {
        & .\.venv\Scripts\python.exe -B .\packaging\check_dev.py $setup
        if ($LASTEXITCODE -ne 0) { throw "Installer test failed ($LASTEXITCODE)" }
    }
    $sum = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    $line = "$sum  $([IO.Path]::GetFileName($setup))"
    [IO.File]::WriteAllText((Join-Path $output 'SHA256SUMS.txt'), $line + [char]10, [Text.Encoding]::ASCII)
    Write-Output $line
} finally { Pop-Location }
