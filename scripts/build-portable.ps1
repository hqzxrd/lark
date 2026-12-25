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

. (Join-Path $PSScriptRoot "lib\portable-build.ps1")

Push-Location $repoRoot
try {
    Assert-Command -Name 'bun' -Hint 'Install Bun from https://bun.sh'
    Assert-Command -Name 'cargo' -Hint 'Install Rust (MSVC toolchain) from https://rustup.rs'

    if ($LocalModules) {
        if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs') -or -not (Test-Path 'src/modules/local/registry.ts')) {
            Write-Host "Local modules requested (-LocalModules), but src-tauri/src/modules/local/mod.rs or src/modules/local/registry.ts is missing." -ForegroundColor Red
            exit 1
        }
    }

    if ($InstallDeps -or -not (Test-Path 'node_modules')) {
        Invoke-BuildStep "Installing frontend dependencies (bun install)" {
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
    $variantLabel = if ($LocalModules) { 'local-modules' } else { 'base' }

    Invoke-BuildStep "Frontend build ($variantLabel)" {
        if ($LocalModules) {
            bun run build:local
        } else {
            bun run build
        }
    }

    Invoke-BuildStep "Cargo release build ($variantLabel)" {
        $extraArgs = if ($LocalModules) { @('--features', 'local-modules') } else { @() }
        Invoke-PortableReleaseBuild -RootPath $repoRoot -ExtraArgs $extraArgs
    }

    $cargoTargetDir = if ($env:CARGO_TARGET_DIR) {
        $env:CARGO_TARGET_DIR
    } else {
        Join-Path $repoRoot 'src-tauri\target'
    }
    $larkExe = Join-Path $cargoTargetDir 'release\lark.exe'
    $serviceExe = Join-Path $cargoTargetDir 'release\lark-service.exe'

    Write-Host "`n=== Verifying portable production binaries ===" -ForegroundColor Cyan
    Assert-ProductionBinary -Path $larkExe -RootPath $repoRoot
    Assert-ProductionBinary -Path $serviceExe -RootPath $repoRoot
    Write-Host "Portable static-CRT binaries verified (0 external VC++ DLLs, 0 test-hooks, 0 local path leaks)"

    Write-Host "`n=== Staging portable release -> $targetDir ===" -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path (Join-Path $targetDir 'bin') | Out-Null
    $null = Copy-SafeBin -SourcePath $larkExe -DestinationDir $targetDir -FileName 'lark.exe'
    $null = Copy-SafeBin -SourcePath $serviceExe -DestinationDir $targetDir -FileName 'lark-service.exe'

    Write-Host "`n=== BUILD COMPLETE ===" -ForegroundColor Green
    Write-Host "Portable output: $targetDir"
    Write-Host "Launch lark.exe and download mihomo / GeoDB / ProxiFyre from Settings -> Updates (or place mihomo.exe in '$targetDir\bin\')."
} finally {
    Pop-Location
}
