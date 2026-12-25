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

function Get-PortableEncodedRustFlags($rootPath) {
    $flags = New-Object System.Collections.Generic.List[string]
    $flags.Add('-C')
    $flags.Add('target-feature=+crt-static')

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $addRemap = {
        param([string]$from, [string]$to)
        if ([string]::IsNullOrWhiteSpace($from)) { return }
        $trimmed = $from.TrimEnd('\', '/')
        if ([string]::IsNullOrWhiteSpace($trimmed)) { return }
        $variants = New-Object System.Collections.Generic.List[string]
        $variants.Add($trimmed)
        if ($trimmed.Length -ge 2 -and $trimmed[1] -eq ':') {
            $variants.Add($trimmed.Substring(0, 1).ToUpperInvariant() + $trimmed.Substring(1))
            $variants.Add($trimmed.Substring(0, 1).ToLowerInvariant() + $trimmed.Substring(1))
        }
        foreach ($v in @($variants)) {
            $variants.Add(($v -replace '\\', '/'))
        }
        foreach ($v in $variants) {
            $arg = "--remap-path-prefix=$v=$to"
            if ($seen.Add($arg)) {
                $flags.Add($arg)
            }
        }
    }

    # rustc evaluates --remap-path-prefix in reverse order (last match wins):
    # register broad USERPROFILE first, then more specific CARGO_HOME and repoRoot.
    if ($env:USERPROFILE) { & $addRemap $env:USERPROFILE '/user' }
    $cargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } elseif ($env:USERPROFILE) {
        Join-Path $env:USERPROFILE '.cargo'
    } else {
        $null
    }
    if ($cargoHome) { & $addRemap $cargoHome '/cargo' }
    if ($rootPath) { & $addRemap $rootPath '/src' }

    return ($flags -join [char]0x1f)
}

function Assert-ProductionBinary($path) {
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $path))
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes)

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

    $leakPatterns = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $up = $env:USERPROFILE.TrimEnd('\', '/')
        $leakPatterns.Add([regex]::Escape($up))
        $leakPatterns.Add([regex]::Escape(($up -replace '\\', '/')))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        $leakPatterns.Add('Users[\\/]' + [regex]::Escape($env:USERNAME) + '(?=[\\/]|$)')
    }
    if (-not [string]::IsNullOrWhiteSpace($repoRoot)) {
        $rr = $repoRoot.TrimEnd('\', '/')
        $leakPatterns.Add([regex]::Escape($rr))
        $leakPatterns.Add([regex]::Escape(($rr -replace '\\', '/')))
    }
    foreach ($pat in $leakPatterns) {
        if ([regex]::IsMatch($ascii, "(?i)$pat") -or [regex]::IsMatch($utf16, "(?i)$pat")) {
            Write-Host "PRIVACY FAIL: Production binary $path embeds unremapped local build paths!" -ForegroundColor Red
            exit 1
        }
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
        $prevEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
        $env:CARGO_ENCODED_RUSTFLAGS = Get-PortableEncodedRustFlags $repoRoot
        try {
            if ($LocalModules) {
                cargo build --manifest-path src-tauri/Cargo.toml --workspace --release --features local-modules
            } else {
                cargo build --manifest-path src-tauri/Cargo.toml --workspace --release
            }
        } finally {
            if ($null -eq $prevEncodedFlags) {
                Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
            } else {
                $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedFlags
            }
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
    Write-Host "Portable static-CRT binaries verified (0 external VC++ DLLs, 0 test-hooks, 0 local path leaks)"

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
