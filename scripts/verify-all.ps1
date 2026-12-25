param(
    [switch]$SkipReleaseBuild,
    [switch]$WithLocalModules,
    [switch]$WithSandbox,
    [string]$ExpectedModule = $env:LARK_EXPECT_MODULE
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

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
        Write-Host "Copied -> $dst"
        return $false
    } catch {
        Copy-Item -Force -Path $src -Destination $newDst
        Write-Host "LOCKED ($dst) -> copied to $newDst" -ForegroundColor Yellow
        return $true
    }
}

function Assert-PortableImports($files) {
    Write-Host "`n=== Portable PE DLL import audit (zero VCRUNTIME/MSVCP dependency) ===" -ForegroundColor Cyan
    foreach ($f in $files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $f))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $vcHits = [regex]::Matches($ascii, '(?i)(VCRUNTIME\d+(_\d+)?|MSVCP\d+(_\d+)?)\.dll')
        if ($vcHits.Count -gt 0) {
            Write-Host "PORTABILITY FAIL: $f imports external VC++ runtime DLL ($($vcHits[0].Value))" -ForegroundColor Red
            exit 1
        }
        Write-Host "Portable imports OK: $f (0 external VC++ DLLs)"
    }
}

function Assert-NoTestHooks($files) {
    foreach ($f in $files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $f))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $hookHits = [regex]::Matches($ascii, 'LARK_TEST_PIPE|--test-pipe')
        if ($hookHits.Count -gt 0) {
            Write-Host "SECURITY FAIL: Production binary $f contains test-hooks!" -ForegroundColor Red
            exit 1
        }
    }
}

Push-Location $repoRoot
try {
    $releaseLarkLocked = $false
    $e2eTargetDir = 'src-tauri/target/e2e-harness'
    $e2eLarkExe = "$e2eTargetDir/release/lark.exe"
    $e2eServiceExe = "$e2eTargetDir/release/lark-service.exe"

    Step "Rust unit + IPC concurrent stress tests (base)" {
        cargo test --manifest-path src-tauri/Cargo.toml --workspace -- --test-threads=1
    }

    if (-not $SkipReleaseBuild) {
        $env:LARK_LOCAL_MODULES = "0"

        Step "Frontend build (base)" {
            bun run build
        }

        Step "Cargo production release build (base, zero test-hooks)" {
            cargo build --manifest-path src-tauri/Cargo.toml --workspace --release
        }

        Assert-NoTestHooks @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')
        Assert-PortableImports @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')

        Write-Host "`n=== Updating production release/lark ===" -ForegroundColor Cyan
        if (Copy-SafeBin 'src-tauri/target/release/lark.exe' 'release/lark' 'lark.exe') {
            $releaseLarkLocked = $true
        }
        if (Copy-SafeBin 'src-tauri/target/release/lark-service.exe' 'release/lark' 'lark-service.exe') {
            $releaseLarkLocked = $true
        }
    } elseif (-not (Test-Path 'dist/index.html')) {
        $env:LARK_LOCAL_MODULES = "0"
        Step "Frontend build (base, required for E2E harness)" {
            bun run build
        }
    }

    Step "Build isolated E2E test harness binaries (base + test-hooks)" {
        cargo build --manifest-path src-tauri/Cargo.toml --target-dir $e2eTargetDir -p lark -p lark-service --release --features test-hooks
    }

    Step "Live WebView2 E2E + Proxy + Per-App + Kill-Switch + Switch (base)" {
        bun tests/e2e/run-e2e.ts --binary $e2eLarkExe --service-binary $e2eServiceExe
    }

    if ($WithLocalModules) {
        if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs') -or -not (Test-Path 'src/modules/local/registry.ts')) {
            Write-Host "FAILED: Local modules not found at src-tauri/src/modules/local/mod.rs or src/modules/local/registry.ts" -ForegroundColor Red
            exit 1
        }

        Step "Rust unit + IPC concurrent stress tests (local-modules)" {
            cargo test --manifest-path src-tauri/Cargo.toml --workspace --features local-modules -- --test-threads=1
        }

        $localStepsCompleted = $false
        try {
            $env:LARK_LOCAL_MODULES = "1"
            Step "Frontend build + local-modules typecheck (local-modules)" {
                bun run build:local
            }

            if (-not $SkipReleaseBuild) {
                Step "Cargo production release build (local-modules, zero test-hooks)" {
                    cargo build --manifest-path src-tauri/Cargo.toml --workspace --release --features local-modules
                }

                Assert-NoTestHooks @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')
                Assert-PortableImports @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')

                Write-Host "`n=== Updating production release/lark-local ===" -ForegroundColor Cyan
                $null = Copy-SafeBin 'src-tauri/target/release/lark.exe' 'release/lark-local' 'lark.exe'
                $null = Copy-SafeBin 'src-tauri/target/release/lark-service.exe' 'release/lark-local' 'lark-service.exe'
            }

            Step "Build isolated E2E test harness binaries (local-modules + test-hooks)" {
                cargo build --manifest-path src-tauri/Cargo.toml --target-dir $e2eTargetDir -p lark -p lark-service --release --features "test-hooks,local-modules"
            }

            Step "Live WebView2 E2E + Local Module (local-modules)" {
                $moduleLabel = $ExpectedModule
                if ([string]::IsNullOrWhiteSpace($moduleLabel)) {
                    $regText = Get-Content -Raw 'src/modules/local/registry.ts'
                    if ($regText -match 'label:\s*["'']([^"'']+)["'']') {
                        $moduleLabel = $Matches[1]
                    }
                }
                $e2eArgs = @('tests/e2e/run-e2e.ts', '--binary', $e2eLarkExe, '--service-binary', $e2eServiceExe)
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

    if ($WithSandbox) {
        $stagedNewBins = @(
            @(
                'release/lark/lark.new.exe',
                'release/lark/lark-service.new.exe'
            ) | Where-Object { Test-Path $_ }
        )

        if ($releaseLarkLocked -or $stagedNewBins.Count -gt 0) {
            Write-Host "FAILED: release/lark binaries were locked (.new.exe staged: $($stagedNewBins -join ', ')). Close running Lark / LarkHelperService instances before running -WithSandbox." -ForegroundColor Red
            exit 1
        }
        if (-not (Test-Path 'release/lark/lark.exe') -or -not (Test-Path 'release/lark/lark-service.exe')) {
            Write-Host "FAILED: Missing production binaries in release/lark for Windows Sandbox verification." -ForegroundColor Red
            exit 1
        }
        Assert-NoTestHooks @('release/lark/lark.exe', 'release/lark/lark-service.exe')

        Step "Windows Sandbox Full-OS Verification (hardened production release/lark)" {
            powershell -NoProfile -ExecutionPolicy Bypass -File tests/sandbox/launch-sandbox.ps1 -Variant base -Wait
        }
    }

    Write-Host "`n=== VERIFICATION PASSED ===" -ForegroundColor Green
} finally {
    Pop-Location
}
