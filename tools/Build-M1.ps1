[CmdletBinding()]
param([switch] $TestInstaller)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$output = Join-Path $repo 'artifacts\m1'
$previousBundle = $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR
$previousRustFlags = $env:CARGO_ENCODED_RUSTFLAGS

function Assert-M1Build([string]$Phase) {
    if ($LASTEXITCODE -ne 0) { throw "$Phase failed ($LASTEXITCODE)" }
}

Push-Location -LiteralPath $repo
try {
    Set-Location -LiteralPath 'core'
    cargo fmt --all -- --check
    Assert-M1Build 'Rust formatting'
    cargo test --locked
    Assert-M1Build 'Rust tests'
    cargo clippy --locked --all-targets -- -D warnings
    Assert-M1Build 'Clippy'
    # Cargo can include the local registry path in serde_json panic locations.
    # The encoded form keeps paths with spaces intact.
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    $flags = @()
    if ($previousRustFlags) { $flags += $previousRustFlags }
    elseif ($env:RUSTFLAGS) { $flags += ($env:RUSTFLAGS -split '\s+' | Where-Object { $_ }) }
    $flags += "--remap-path-prefix=$([IO.Path]::GetFullPath($cargoHome))=/cargo"
    $flags += "--remap-path-prefix=$([IO.Path]::GetFullPath($repo))=/flurux"
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    try {
        cargo build --locked --release
        Assert-M1Build 'Core'
    } finally {
        $env:CARGO_ENCODED_RUSTFLAGS = $previousRustFlags
    }
    $core = Join-Path $repo 'core\target\release\flurux-core.exe'

    Set-Location -LiteralPath (Join-Path $repo 'desktop')
    dotnet build -c Release --nologo
    Assert-M1Build 'Desktop build'
    dotnet .\tests\Flurux.Integration\bin\Release\net10.0-windows\Flurux.Integration.dll $core (Join-Path $output 'screens')
    Assert-M1Build 'Desktop integration'
    $portable = Join-Path $output 'portable'
    dotnet publish src/Flurux.Desktop -c Release --nologo --runtime win-x64 --self-contained true -p:RestoreSources=https://api.nuget.org/v3/index.json -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $portable
    Assert-M1Build 'Self-contained bundle'
    Copy-Item -LiteralPath $core -Destination (Join-Path $portable 'FLURUX.Core.exe') -Force
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = [IO.Path]::GetFullPath((Join-Path $output 'extract'))
    $process = Start-Process -FilePath (Join-Path $portable 'FLURUX.Desktop.exe') -ArgumentList '--self-test' -WindowStyle Hidden -PassThru
    if (-not $process.WaitForExit(45000)) {
        $process.Kill()
        throw 'Desktop self-test timed out'
    }
    if ($process.ExitCode -ne 0) { throw "Self-test failed ($($process.ExitCode))" }
    Set-Location -LiteralPath $repo
    & .\packaging\m1\build.cmd
    Assert-M1Build 'Preview installer'
    if ($TestInstaller) {
        & .\.venv\Scripts\python.exe -B .\packaging\m1\check_setup.py
        Assert-M1Build 'Setup dialog and isolated MSI lifecycle'
    }
} finally {
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = $previousBundle
    Pop-Location
}
