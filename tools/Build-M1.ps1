[CmdletBinding()]
param([switch] $TestInstaller, [switch] $Stable)
if ($TestInstaller) { throw 'Use tools/Build-Dev.ps1 -Stable -Runtime <archive> -TestInstaller for 1.0.3.' }
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$output = Join-Path $repo 'artifacts\dev'
$previousBundle = $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR
$previousRustFlags = $env:CARGO_ENCODED_RUSTFLAGS

function Assert-M1Build([string]$Phase) {
    if ($LASTEXITCODE -ne 0) { throw "$Phase failed ($LASTEXITCODE)" }
}

Push-Location -LiteralPath $repo
try {
    & .\.venv\Scripts\python.exe -B tools\build_policy.py check
    Assert-M1Build 'Compiler policy'
    $revision = git -c "safe.directory=$($repo.Replace('\','/'))" rev-parse HEAD
    Assert-M1Build 'Source revision'
    if ($revision -notmatch '^[a-f0-9]{40}$') { throw 'Invalid source revision' }
    $channel = if ($Stable) { 'stable' } else { 'dev' }
    $env:FLURUX_BUILD_ID = "$channel-1.0.3-$revision-$([DateTime]::UtcNow.Ticks)"
    if ((rustc --version) -notlike 'rustc 1.100.1 *' -or (dotnet --version) -ne '10.0.300') { throw 'Use Rust 1.100.1 and .NET SDK 10.0.300' }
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
    $flags = @('-Ctarget-cpu=x86-64')
    $flags += "--remap-path-prefix=$([IO.Path]::GetFullPath($cargoHome))=/cargo"
    $flags += "--remap-path-prefix=$([IO.Path]::GetFullPath($repo))=/flurux"
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    try {
        cargo build --locked --release --target x86_64-pc-windows-msvc
        Assert-M1Build 'Core'
    } finally {
        $env:CARGO_ENCODED_RUSTFLAGS = $previousRustFlags
    }
    $core = Join-Path $repo 'core\target\x86_64-pc-windows-msvc\release\flurux-core.exe'
    if ((& $core --build-id) -cne $env:FLURUX_BUILD_ID) { throw 'Core build ID mismatch' }
    $cpu = & $core --cpu-status | ConvertFrom-Json
    Assert-M1Build 'Core CPU report'
    if ($null -eq $cpu.hardware -or $null -eq $cpu.available -or @($cpu.available | Where-Object { $_ -notin $cpu.hardware }).Count) {
        throw 'Core CPU report is inconsistent'
    }

    Set-Location -LiteralPath (Join-Path $repo 'desktop')
    dotnet build -c Release --nologo
    Assert-M1Build 'Desktop build'
    dotnet .\tests\Flurux.Integration\bin\Release\net10.0-windows\Flurux.Integration.dll $core (Join-Path $output 'screens')
    Assert-M1Build 'Desktop integration'
    $portable = Join-Path $output 'bin'
    dotnet publish src/Flurux.Desktop -c Release --nologo --runtime win-x64 --self-contained true -p:RestoreSources=https://api.nuget.org/v3/index.json -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $portable
    Assert-M1Build 'Self-contained bundle'
    & (Join-Path $repo '.venv\Scripts\python.exe') -B (Join-Path $repo 'tools\build_policy.py') runtime
    Assert-M1Build 'Runtime policy'
    Copy-Item -LiteralPath $core -Destination (Join-Path $portable 'FLURUX.Core.exe') -Force
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = [IO.Path]::GetFullPath((Join-Path $output 'extract'))
    $process = Start-Process -FilePath (Join-Path $portable 'FLURUX.Desktop.exe') -ArgumentList '--self-test' -WindowStyle Hidden -PassThru
    if (-not $process.WaitForExit(45000)) {
        $process.Kill()
        throw 'Desktop self-test timed out'
    }
    if ($process.ExitCode -ne 0) { throw "Self-test failed ($($process.ExitCode))" }
} finally {
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = $previousBundle
    Pop-Location
}
