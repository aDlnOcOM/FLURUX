[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Runtime,
    [string] $Standalone,
    [switch] $Stable,
    [switch] $TestInstaller
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$archive = (Resolve-Path -LiteralPath $Runtime).Path
$output = Join-Path $repo 'artifacts\dev'
$common = $output
$output = Join-Path $repo 'artifacts\release-1.0.3'
$originalID = $env:FLURUX_BUILD_ID
$setup = Join-Path $output 'FLURUX-1.0.3-Setup-x64.exe'
Push-Location -LiteralPath $repo
try {
    if ($Stable) {
        $changes = git -c "safe.directory=$($repo.Replace('\','/'))" status --porcelain
        if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Stable installer requires a clean revision.' }
    } elseif ($TestInstaller -or $Standalone) {
        throw 'MSI replaces the installed product. Use -Stable on a clean release revision.'
    }
    & .\tools\Build-M1.ps1 -Stable:$Stable
    if (-not $Stable) {
        & .\.venv\Scripts\python.exe -B .\packaging\build_preview.py $archive
        if ($LASTEXITCODE -ne 0) { throw "Development desktop failed ($LASTEXITCODE)" }
        return
    }
    $testArgs = @()
    if ($Standalone) {
        $output = Join-Path $output 'full'
        $setup = Join-Path $output 'FLURUX-1.0.3-Full-STANDALONE-x64.exe'
        $testArgs += @('--standalone', (Resolve-Path -LiteralPath $Standalone).Path)
    }
    if ($TestInstaller) { $testArgs += '--test-dialog' }
    & .\packaging\build_dev.cmd $archive $setup @testArgs
    if ($LASTEXITCODE -ne 0) { throw "Setup failed ($LASTEXITCODE)" }
    if ($TestInstaller) {
        & .\.venv\Scripts\python.exe -B .\packaging\check_dev.py $setup
        if ($LASTEXITCODE -ne 0) { throw "Installer test failed ($LASTEXITCODE)" }
    }
    $sum = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    $components = Get-Content -Raw -LiteralPath (Join-Path $output 'build-components.json') | ConvertFrom-Json
    if ($components.build_id -cne $env:FLURUX_BUILD_ID -or (Get-Item -LiteralPath $setup).VersionInfo.Comments -cne $env:FLURUX_BUILD_ID) { throw 'Mixed release builds' }
    $revision = ($env:FLURUX_BUILD_ID -split '-')[2]
    $status = git -c "safe.directory=$($repo.Replace('\','/'))" status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify source status' }
    $manifest = [ordered]@{
        build_id = $env:FLURUX_BUILD_ID
        revision = $revision
        dirty = [bool]$status
        setup = [IO.Path]::GetFileName($setup)
        sha256 = $sum
        binary_sha256 = $components.sha256
        rust = @{ compiler = (rustc --version); target = 'x86_64-pc-windows-msvc'; cpu = 'x86-64' }
        msvc = @{ target = 'x64'; baseline = 'SSE2'; inherited_flags = $false }
        desktop = @{ sdk = (dotnet --version); target = 'win-x64'; packs = (Get-Content -Raw -LiteralPath (Join-Path $common 'dotnet-runtime.json') | ConvertFrom-Json) }
        python = @{ runtime = '3.12.16'; target = 'win-x64'; archive_sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() }
        standalone = [bool]$Standalone
        optional_components = @{ tor = '16.0.1'; flowseal_base = '2.0.0' }
    }
    if ($Standalone) {
        $manifest.optional_components['sing_box'] = '1.14.4'
        $manifest.optional_components['sing_box_masque'] = '1.15.0-alpha.13'
        $manifest.optional_components['xray'] = '26.11.9'
    }
    [IO.File]::WriteAllText((Join-Path $output 'build-manifest.json'), ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    $line = "$sum  $([IO.Path]::GetFileName($setup))"
    [IO.File]::WriteAllText((Join-Path $output 'SHA256SUMS.txt'), $line + [char]10, [Text.Encoding]::ASCII)
    Write-Output $line
} finally {
    $env:FLURUX_BUILD_ID = $originalID
    Pop-Location
}
