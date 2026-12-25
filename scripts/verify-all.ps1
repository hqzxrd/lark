param(
    [switch]$SkipReleaseBuild,
    [switch]$WithLocalModules,
    [switch]$WithSandbox,
    [string]$ExpectedModule = $env:LARK_EXPECT_MODULE
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

. (Join-Path $PSScriptRoot "lib\portable-build.ps1")

function Invoke-LocalModulesSuite {
    param(
        [Parameter(Mandatory = $true)][string]$E2eTargetDir,
        [Parameter(Mandatory = $true)][string]$E2eLarkExe,
        [Parameter(Mandatory = $true)][string]$E2eServiceExe
    )

    if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs') -or -not (Test-Path 'src/modules/local/registry.ts')) {
        Write-Host "FAILED: Local modules not found at src-tauri/src/modules/local/mod.rs or src/modules/local/registry.ts" -ForegroundColor Red
        exit 1
    }

    Invoke-BuildStep "Rust unit + IPC concurrent stress tests (local-modules)" {
        cargo test --manifest-path src-tauri/Cargo.toml --workspace --features local-modules -- --test-threads=1
    }

    $localStepsCompleted = $false
    try {
        $env:LARK_LOCAL_MODULES = "1"
        Invoke-BuildStep "Frontend build + local-modules typecheck (local-modules)" {
            bun run build:local
        }

        if (-not $SkipReleaseBuild) {
            Invoke-BuildStep "Cargo production release build (local-modules, zero test-hooks)" {
                Invoke-PortableReleaseBuild -RootPath $repoRoot -ExtraArgs @('--features', 'local-modules')
            }

            $releaseBins = @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')
            Assert-NoTestHooks -Files $releaseBins
            Assert-PortableImports -Files $releaseBins
            Assert-NoLocalPathLeaks -Files $releaseBins -RootPath $repoRoot

            Write-Host "`n=== Updating production release/lark-local ===" -ForegroundColor Cyan
            $null = Copy-SafeBin -SourcePath 'src-tauri/target/release/lark.exe' -DestinationDir 'release/lark-local' -FileName 'lark.exe'
            $null = Copy-SafeBin -SourcePath 'src-tauri/target/release/lark-service.exe' -DestinationDir 'release/lark-local' -FileName 'lark-service.exe'
        }

        Invoke-BuildStep "Build isolated E2E test harness binaries (local-modules + test-hooks)" {
            cargo build --manifest-path src-tauri/Cargo.toml --target-dir $E2eTargetDir -p lark -p lark-service --release --features "test-hooks,local-modules"
        }

        Invoke-BuildStep "Live WebView2 E2E + Local Module (local-modules)" {
            $moduleLabel = $ExpectedModule
            if ([string]::IsNullOrWhiteSpace($moduleLabel)) {
                $regText = Get-Content -Raw 'src/modules/local/registry.ts'
                if ($regText -match 'label:\s*["'']([^"'']+)["'']') {
                    $moduleLabel = $Matches[1]
                }
            }
            $e2eArgs = @('tests/e2e/run-e2e.ts', '--binary', $E2eLarkExe, '--service-binary', $E2eServiceExe)
            if (-not [string]::IsNullOrWhiteSpace($moduleLabel)) {
                $e2eArgs += @('--expect-module', $moduleLabel)
            }
            & bun @e2eArgs
        }

        $localStepsCompleted = $true
    } finally {
        $env:LARK_LOCAL_MODULES = "0"
        Write-Host "`n=== Restoring clean base frontend dist ===" -ForegroundColor Cyan
        $global:LASTEXITCODE = 0
        bun run build
        $restoreCode = $LASTEXITCODE
        if ($restoreCode -ne 0) {
            Write-Host "FAILED: Restore clean base frontend build (exit $restoreCode)" -ForegroundColor Red
            if ($localStepsCompleted) {
                exit $restoreCode
            }
        }
    }
}

function Invoke-SandboxSuite {
    param([Parameter(Mandatory = $true)][bool]$ReleaseLarkLocked)

    $stagedNewBins = @(
        @('release/lark/lark.new.exe', 'release/lark/lark-service.new.exe') |
            Where-Object { Test-Path $_ }
    )

    if ($ReleaseLarkLocked -or $stagedNewBins.Count -gt 0) {
        Write-Host "FAILED: release/lark binaries were locked (.new.exe staged: $($stagedNewBins -join ', ')). Close running Lark / LarkHelperService instances before running -WithSandbox." -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path 'release/lark/lark.exe') -or -not (Test-Path 'release/lark/lark-service.exe')) {
        Write-Host "FAILED: Missing production binaries in release/lark for Windows Sandbox verification." -ForegroundColor Red
        exit 1
    }
    Assert-NoTestHooks -Files @('release/lark/lark.exe', 'release/lark/lark-service.exe')

    Invoke-BuildStep "Windows Sandbox Full-OS Verification (hardened production release/lark)" {
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/sandbox/launch-sandbox.ps1 -Variant base -Wait
    }
}

Push-Location $repoRoot
try {
    $releaseLarkLocked = $false
    $e2eTargetDir = 'src-tauri/target/e2e-harness'
    $e2eLarkExe = "$e2eTargetDir/release/lark.exe"
    $e2eServiceExe = "$e2eTargetDir/release/lark-service.exe"

    Invoke-BuildStep "Rust unit + IPC concurrent stress tests (base)" {
        cargo test --manifest-path src-tauri/Cargo.toml --workspace -- --test-threads=1
    }

    if (-not $SkipReleaseBuild) {
        $env:LARK_LOCAL_MODULES = "0"

        Invoke-BuildStep "Frontend build (base)" {
            bun run build
        }

        Invoke-BuildStep "Cargo production release build (base, zero test-hooks)" {
            Invoke-PortableReleaseBuild -RootPath $repoRoot
        }

        $releaseBins = @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')
        Assert-NoTestHooks -Files $releaseBins
        Assert-PortableImports -Files $releaseBins
        Assert-NoLocalPathLeaks -Files $releaseBins -RootPath $repoRoot

        Write-Host "`n=== Updating production release/lark ===" -ForegroundColor Cyan
        if (Copy-SafeBin -SourcePath 'src-tauri/target/release/lark.exe' -DestinationDir 'release/lark' -FileName 'lark.exe') {
            $releaseLarkLocked = $true
        }
        if (Copy-SafeBin -SourcePath 'src-tauri/target/release/lark-service.exe' -DestinationDir 'release/lark' -FileName 'lark-service.exe') {
            $releaseLarkLocked = $true
        }
    } elseif (-not (Test-Path 'dist/index.html')) {
        $env:LARK_LOCAL_MODULES = "0"
        Invoke-BuildStep "Frontend build (base, required for E2E harness)" {
            bun run build
        }
    }

    Invoke-BuildStep "Build isolated E2E test harness binaries (base + test-hooks)" {
        cargo build --manifest-path src-tauri/Cargo.toml --target-dir $e2eTargetDir -p lark -p lark-service --release --features test-hooks
    }

    Invoke-BuildStep "Live WebView2 E2E + Proxy + Per-App + Kill-Switch + Switch (base)" {
        bun tests/e2e/run-e2e.ts --binary $e2eLarkExe --service-binary $e2eServiceExe
    }

    if ($WithLocalModules) {
        Invoke-LocalModulesSuite -E2eTargetDir $e2eTargetDir -E2eLarkExe $e2eLarkExe -E2eServiceExe $e2eServiceExe
    }

    if ($WithSandbox) {
        Invoke-SandboxSuite -ReleaseLarkLocked $releaseLarkLocked
    }

    Write-Host "`n=== VERIFICATION PASSED ===" -ForegroundColor Green
} finally {
    Pop-Location
}
