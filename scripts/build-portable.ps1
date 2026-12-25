param(
    [switch]$LocalModules,
    [switch]$InstallDeps,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$callerDir = (Get-Location).ProviderPath
$resolvedOutDir = if ($OutDir) {
    if ([System.IO.Path]::IsPathRooted($OutDir)) {
        [System.IO.Path]::GetFullPath($OutDir)
    } else {
        [System.IO.Path]::GetFullPath((Join-Path $callerDir $OutDir))
    }
} else {
    $null
}
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Require-Command($name, $hint) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        Write-Host "Required tool '$name' was not found in PATH. $hint" -ForegroundColor Red
        exit 1
    }
}

function Step($name, [scriptblock]$action) {
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $action
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host "FAILED: $name (exit $code)" -ForegroundColor Red
        exit $code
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
        Write-Host "PORTABILITY FAIL: $path imports external VC++ runtime DLL ($($vcHits[0].Value))" -ForegroundColor Red
        exit 1
    }

    $hookHits = [regex]::Matches($ascii, 'LARK_TEST_PIPE|--test-pipe')
    if ($hookHits.Count -gt 0) {
        Write-Host "SECURITY FAIL: Production binary $path contains test-hooks!" -ForegroundColor Red
        exit 1
    }
}

Push-Location $repoRoot
try {
    Require-Command 'bun' 'Install Bun from https://bun.sh'
    Require-Command 'cargo' 'Install Rust (MSVC toolchain) from https://rustup.rs'

    if ($LocalModules) {
        if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs') -or -not (Test-Path 'src/modules/local/registry.ts')) {
            Write-Host "Local modules requested (-LocalModules), but src-tauri/src/modules/local/mod.rs or src/modules/local/registry.ts is missing." -ForegroundColor Red
            exit 1
        }
    }

    if ($InstallDeps -or -not (Test-Path 'node_modules')) {
        Step "Installing frontend dependencies (bun install)" {
            bun install --frozen-lockfile
        }
    }

    $targetDir = if ($resolvedOutDir) {
        $resolvedOutDir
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
} finally {
    Pop-Location
}
