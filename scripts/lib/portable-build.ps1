# Shared build, staging, and binary-audit helpers for portable release scripts.

function Assert-Command {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Hint
    )
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Write-Host "Required tool '$Name' was not found in PATH. $Hint" -ForegroundColor Red
        exit 1
    }
}

function Invoke-BuildStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $Action
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host "FAILED: $Name (exit $code)" -ForegroundColor Red
        exit $code
    }
}

function Copy-SafeBin {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [Parameter(Mandatory = $true)][string]$FileName
    )
    New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null
    $dst = Join-Path $DestinationDir $FileName
    $newDst = Join-Path $DestinationDir ($FileName -replace '\.exe$', '.new.exe')
    try {
        Copy-Item -Force -Path $SourcePath -Destination $dst
        if (Test-Path $newDst) {
            Remove-Item -Force $newDst -ErrorAction SilentlyContinue
        }
        Write-Host "Staged -> $dst"
        return $false
    } catch {
        Copy-Item -Force -Path $SourcePath -Destination $newDst
        Write-Host "LOCKED ($dst) -> staged as $newDst" -ForegroundColor Yellow
        return $true
    }
}

function Get-PortableEncodedRustFlags {
    param([string]$RootPath)

    $flags = New-Object System.Collections.Generic.List[string]
    $flags.Add('-C')
    $flags.Add('target-feature=+crt-static')

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $addRemap = {
        param([string]$From, [string]$To)
        if ([string]::IsNullOrWhiteSpace($From)) { return }
        $trimmed = $From.TrimEnd('\', '/')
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
            $arg = "--remap-path-prefix=$v=$To"
            if ($seen.Add($arg)) {
                $flags.Add($arg)
            }
        }
    }

    # rustc evaluates --remap-path-prefix in reverse order (last match wins):
    # register broad USERPROFILE first, then more specific CARGO_HOME and RootPath.
    if ($env:USERPROFILE) { & $addRemap $env:USERPROFILE '/user' }
    $cargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } elseif ($env:USERPROFILE) {
        Join-Path $env:USERPROFILE '.cargo'
    } else {
        $null
    }
    if ($cargoHome) { & $addRemap $cargoHome '/cargo' }
    if ($RootPath) { & $addRemap $RootPath '/src' }

    return ($flags -join [char]0x1f)
}

function Invoke-PortableReleaseBuild {
    param(
        [Parameter(Mandatory = $true)][string]$RootPath,
        [string[]]$ExtraArgs = @()
    )
    $prevEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
    $env:CARGO_ENCODED_RUSTFLAGS = Get-PortableEncodedRustFlags -RootPath $RootPath
    try {
        & cargo build --manifest-path src-tauri/Cargo.toml --workspace --release @ExtraArgs
    } finally {
        if ($null -eq $prevEncodedFlags) {
            Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
        } else {
            $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedFlags
        }
    }
}

function Assert-NoTestHooks {
    param([Parameter(Mandatory = $true)][string[]]$Files)

    foreach ($file in $Files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $file))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $hookHits = [regex]::Matches($ascii, 'LARK_TEST_PIPE|--test-pipe')
        if ($hookHits.Count -gt 0) {
            Write-Host "SECURITY FAIL: Production binary $file contains test-hooks!" -ForegroundColor Red
            exit 1
        }
    }
}

function Assert-PortableImports {
    param([Parameter(Mandatory = $true)][string[]]$Files)

    foreach ($file in $Files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $file))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $vcHits = [regex]::Matches($ascii, '(?i)(VCRUNTIME\d+(_\d+)?|MSVCP\d+(_\d+)?)\.dll')
        if ($vcHits.Count -gt 0) {
            Write-Host "PORTABILITY FAIL: $file imports external VC++ runtime DLL ($($vcHits[0].Value))" -ForegroundColor Red
            exit 1
        }
        Write-Host "Portable imports OK: $file (0 external VC++ DLLs)"
    }
}

function Assert-NoLocalPathLeaks {
    param(
        [Parameter(Mandatory = $true)][string[]]$Files,
        [Parameter(Mandatory = $true)][string]$RootPath
    )
    $leakPatterns = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $up = $env:USERPROFILE.TrimEnd('\', '/')
        $leakPatterns.Add([regex]::Escape($up))
        $leakPatterns.Add([regex]::Escape(($up -replace '\\', '/')))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        $leakPatterns.Add('Users[\\/]' + [regex]::Escape($env:USERNAME) + '(?=[\\/]|$)')
    }
    if (-not [string]::IsNullOrWhiteSpace($RootPath)) {
        $rr = $RootPath.TrimEnd('\', '/')
        $leakPatterns.Add([regex]::Escape($rr))
        $leakPatterns.Add([regex]::Escape(($rr -replace '\\', '/')))
    }

    foreach ($file in $Files) {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $file))
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes)
        foreach ($pattern in $leakPatterns) {
            if ([regex]::IsMatch($ascii, "(?i)$pattern") -or [regex]::IsMatch($utf16, "(?i)$pattern")) {
                Write-Host "PRIVACY FAIL: Production binary $file embeds unremapped local build paths!" -ForegroundColor Red
                exit 1
            }
        }
        Write-Host "Local path hygiene OK: $file (0 local build path leaks)"
    }
}

function Assert-ProductionBinary {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$RootPath
    )
    Assert-NoTestHooks -Files @($Path)
    Assert-PortableImports -Files @($Path)
    Assert-NoLocalPathLeaks -Files @($Path) -RootPath $RootPath
}
