param(
    [switch]$SkipReleaseBuild,
    [switch]$WithLocalModules,
    [switch]$WithSandbox
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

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
        Write-Host "Copied -> $dst"
    } catch {
        Copy-Item -Force -Path $src -Destination $newDst
        Write-Host "LOCKED ($dst) -> copied to $newDst" -ForegroundColor Yellow
    }
}

function Assert-PortableImports($files) {
    Write-Host "`n=== Portable PE DLL import audit (zero VCRUNTIME/MSVCP dependency) ===" -ForegroundColor Cyan
    foreach ($f in $files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $f))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $vcHits = [regex]::Matches($ascii, '(?i)(VCRUNTIME\d+(_\d+)?|MSVCP\d+(_\d+)?)\.dll')
        if ($vcHits.Count -gt 0) {
            Write-Error "PORTABILITY FAIL: $f imports external VC++ runtime DLL ($($vcHits[0].Value))"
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
            Write-Error "SECURITY FAIL: Production binary $f contains test-hooks!"
            exit 1
        }
    }
}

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
    Copy-SafeBin 'src-tauri/target/release/lark.exe' 'release/lark' 'lark.exe'
    Copy-SafeBin 'src-tauri/target/release/lark-service.exe' 'release/lark' 'lark-service.exe'
}

Step "Build isolated E2E test harness binaries (base + test-hooks)" {
    cargo build --manifest-path src-tauri/Cargo.toml -p lark -p lark-service --release --features test-hooks
}

Step "Live WebView2 E2E + Proxy + Per-App + Kill-Switch + Switch (base)" {
    bun tests/e2e/run-e2e.ts --binary src-tauri/target/release/lark.exe --service-binary src-tauri/target/release/lark-service.exe
}

if ($WithLocalModules) {
    if (-not (Test-Path 'src-tauri/src/modules/local/mod.rs')) {
        Write-Error "Local modules not found at src-tauri/src/modules/local/mod.rs"
        exit 1
    }

    Step "Rust unit + IPC concurrent stress tests (local-modules)" {
        cargo test --manifest-path src-tauri/Cargo.toml --workspace --features local-modules -- --test-threads=1
    }

    if (-not $SkipReleaseBuild) {
        Step "Frontend build (local-modules)" {
            bun run build:local
        }

        Step "Cargo production release build (local-modules, zero test-hooks)" {
            cargo build --manifest-path src-tauri/Cargo.toml --workspace --release --features local-modules
        }

        Assert-NoTestHooks @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')
        Assert-PortableImports @('src-tauri/target/release/lark.exe', 'src-tauri/target/release/lark-service.exe')

        Write-Host "`n=== Updating production release/lark-local ===" -ForegroundColor Cyan
        Copy-SafeBin 'src-tauri/target/release/lark.exe' 'release/lark-local' 'lark.exe'
        Copy-SafeBin 'src-tauri/target/release/lark-service.exe' 'release/lark-local' 'lark-service.exe'
    }
}

if ($WithSandbox) {
    Step "Windows Sandbox Full-OS Verification (hardened production release/lark)" {
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/sandbox/launch-sandbox.ps1 -Variant base -Wait
    }
}

Write-Host "`n=== VERIFICATION PASSED ===" -ForegroundColor Green
