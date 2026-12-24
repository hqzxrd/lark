param(
    [switch]$LocalModules,
    [switch]$InstallDeps,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

function Require-Command($name, $hint) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        Write-Error "Required tool '$name' was not found in PATH. $hint"
        exit 1
    }
}

function Step($name, [scriptblock]$action) {
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $action
    if ($LASTEXITCODE -ne 0) {
        Write-Error "FAILED: $name (exit $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

function Copy-SafeBin($src, $dstDir, $name) {
    New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    $dst = Join-Path $dstDir $name
    $newDst = Join-Path $dstDir ($name -replace '\.exe$', '.new.exe')
    try {
        Copy-Item -Force -Path $src -Destination $dst
        if (Test-Path $newDst) { Remove-Item -Force $newDst -ErrorAction SilentlyContinue }
        Write-Host "Staged -> $dst"
    } catch {
        Copy-Item -Force -Path $src -Destination $newDst
        Write-Host "LOCKED ($dst) -> staged as $newDst" -ForegroundColor Yellow
    }
}

function Assert-ProductionBinary($path) {
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $path))
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)

    $vcHits = [regex]::Matches($ascii, '(?i)(VCRUNTIME\d+(_\d+)?|MSVCP\d+(_\d+)?)\.dll')
    if ($vcHits.Count -gt 0) {
        Write-Error "PORTABILITY FAIL: $path imports external VC++ runtime DLL ($($vcHits[0].Value))"
        exit 1
    }

    $hookHits = [regex]::Matches($ascii, 'LARK_TEST_PIPE|--test-pipe')
    if ($hookHits.Count -gt 0) {
        Write-Error "SECURITY FAIL: Production binary $path contains test-hooks!"
        exit 1
    }
}

Require-Command 'bun' 'Install Bun from https://bun.sh'
Require-Command 'cargo' 'Install Rust (MSVC toolchain) from https://rustup.rs'

if ($LocalModules) {
    if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs') -or -not (Test-Path 'src/modules/local/registry.ts')) {
        Write-Error "Local modules requested (-LocalModules), but src-tauri/src/modules/local/mod.rs or src/modules/local/registry.ts is missing."
        exit 1
    }
}

if ($InstallDeps -or -not (Test-Path 'node_modules')) {
    Step "Installing frontend dependencies (bun install)" {
        bun install --frozen-lockfile
    }
}

$targetDir = if ($OutDir) {
    $OutDir
} elseif ($LocalModules) {
    Join-Path $repoRoot 'release\lark-local'
} else {
    Join-Path $repoRoot 'release\lark'
}

$env:LARK_LOCAL_MODULES = if ($LocalModules) { '1' } else { '0' }

Step ("Frontend build ({0})" -f ($(if ($LocalModules) { 'local-modules' } else { 'base' }))) {
    if ($LocalModules) {
        bun run build:local
    } else {
        bun run build
    }
}

Step ("Cargo release build ({0})" -f ($(if ($LocalModules) { 'local-modules' } else { 'base' }))) {
    if ($LocalModules) {
        cargo build --manifest-path src-tauri/Cargo.toml --workspace --release --features local-modules
    } else {
        cargo build --manifest-path src-tauri/Cargo.toml --workspace --release
    }
}

$cargoTargetDir = if ($env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR
} else {
    Join-Path $repoRoot 'src-tauri\target'
}
$larkExe = Join-Path $cargoTargetDir 'release\lark.exe'
$serviceExe = Join-Path $cargoTargetDir 'release\lark-service.exe'

Write-Host "`n=== Verifying portable production binaries ===" -ForegroundColor Cyan
Assert-ProductionBinary $larkExe
Assert-ProductionBinary $serviceExe
Write-Host "Portable static-CRT binaries verified (0 external VC++ DLLs, 0 test-hooks)"

Write-Host "`n=== Staging portable release -> $targetDir ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path (Join-Path $targetDir 'bin') | Out-Null
Copy-SafeBin $larkExe $targetDir 'lark.exe'
Copy-SafeBin $serviceExe $targetDir 'lark-service.exe'

Write-Host "`n=== BUILD COMPLETE ===" -ForegroundColor Green
Write-Host "Portable output: $targetDir"
Write-Host "Launch lark.exe and download mihomo / GeoDB / ProxiFyre from Settings -> Updates (or place mihomo.exe in '$targetDir\bin\')."
