param(
    [switch]$SkipRust,
    [switch]$SkipFrontend,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Invoke-Step {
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

function Test-ExcludedPath {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath
    )

    $segments = $RelativePath -split '[\\/]'
    foreach ($segment in $segments) {
        if ($segment -in @('target', 'node_modules', 'tests', 'local')) {
            return $true
        }
    }
    return $false
}

function Write-FileLengthReport {
    param(
        [Parameter(Mandatory = $true)][string]$RootPath,
        [int]$Threshold = 450,
        [int]$Top = 10
    )

    Write-Host "`n=== File-length report (production .rs/.ts/.tsx, > $Threshold lines) ===" -ForegroundColor Cyan
    try {
        $scanRoots = New-Object System.Collections.Generic.List[string]
        foreach ($rel in @('src', 'src-tauri\src')) {
            $candidate = Join-Path $RootPath $rel
            if (Test-Path -LiteralPath $candidate -PathType Container) {
                $scanRoots.Add($candidate)
            }
        }

        $cratesDir = Join-Path $RootPath 'src-tauri\crates'
        if (Test-Path -LiteralPath $cratesDir -PathType Container) {
            $crateDirs = Get-ChildItem -LiteralPath $cratesDir -Directory -ErrorAction SilentlyContinue
            foreach ($crateDir in $crateDirs) {
                $crateSrc = Join-Path $crateDir.FullName 'src'
                if (Test-Path -LiteralPath $crateSrc -PathType Container) {
                    $scanRoots.Add($crateSrc)
                }
            }
        }

        $rootPrefix = $RootPath.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        $results = New-Object System.Collections.Generic.List[object]

        foreach ($scanRoot in $scanRoots) {
            $files = Get-ChildItem -LiteralPath $scanRoot -Recurse -File -ErrorAction SilentlyContinue
            foreach ($file in $files) {
                if ($file.Extension -notin @('.rs', '.ts', '.tsx')) {
                    continue
                }
                $fullPath = $file.FullName
                if ($fullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $relPath = $fullPath.Substring($rootPrefix.Length)
                } else {
                    $relPath = $fullPath
                }

                if (Test-ExcludedPath -RelativePath $relPath) {
                    continue
                }

                $lineCount = [System.IO.File]::ReadAllLines($fullPath).Length
                if ($lineCount -gt $Threshold) {
                    $results.Add([pscustomobject]@{
                        Lines = $lineCount
                        Path  = ($relPath -replace '\\', '/')
                    })
                }
            }
        }

        if ($results.Count -eq 0) {
            Write-Host "No production files exceed $Threshold lines." -ForegroundColor Green
            return
        }

        Write-Host "$($results.Count) production file(s) exceed $Threshold lines (top $Top):" -ForegroundColor Yellow
        $topFiles = $results | Sort-Object -Property @{ Expression = 'Lines'; Descending = $true }, @{ Expression = 'Path'; Descending = $false } | Select-Object -First $Top
        foreach ($entry in $topFiles) {
            Write-Host ("  {0,5}  {1}" -f $entry.Lines, $entry.Path)
        }
    } catch {
        Write-Host "WARNING: File-length report skipped ($($_.Exception.Message))" -ForegroundColor Yellow
    }
}

$hasLocalRust = Test-Path -LiteralPath (Join-Path $RepoRoot 'src-tauri\src\modules\local\mod.rs')
$hasLocalTs = Test-Path -LiteralPath (Join-Path $RepoRoot 'src\modules\local\tsconfig.json')

if (-not $SkipRust) {
    Push-Location (Join-Path $RepoRoot 'src-tauri')
    try {
        Invoke-Step 'Rust fmt check' {
            cargo fmt --all -- --check
        }

        Invoke-Step 'Rust clippy (workspace)' {
            cargo clippy --workspace --all-targets -- -D warnings
        }

        if ($hasLocalRust) {
            Invoke-Step 'Rust clippy (local-modules)' {
                cargo clippy --features local-modules --all-targets -- -D warnings
            }
        }

        Invoke-Step 'Rust check (test-hooks)' {
            cargo check --features test-hooks
        }

        Invoke-Step 'Rust check (lark-service test-hooks)' {
            cargo check -p lark-service --features test-hooks
        }

        if (-not $SkipTests) {
            Invoke-Step 'Rust tests (workspace)' {
                cargo test --workspace
            }

            if ($hasLocalRust) {
                Invoke-Step 'Rust tests (local-modules)' {
                    cargo test --features local-modules
                }
            }
        }

        Invoke-Step 'Rust -> TS types freshness (ts-rs)' {
            $generatedDir = Join-Path $RepoRoot 'src\shared\api\generated'
            if (-not (Test-Path -LiteralPath $generatedDir -PathType Container)) {
                Write-Host "Missing generated types directory: $generatedDir" -ForegroundColor Red
                Write-Host "Run: cargo test -p lark-core --test export_ts -- --ignored" -ForegroundColor Yellow
                $global:LASTEXITCODE = 1
                return
            }

            $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lark-ts-rs-" + [System.Guid]::NewGuid().ToString('N'))
            $prevExportDir = $env:TS_RS_EXPORT_DIR
            try {
                New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
                $env:TS_RS_EXPORT_DIR = $tmpDir

                cargo test -p lark-core --test export_ts -- --ignored --nocapture
                if ($LASTEXITCODE -ne 0) {
                    return
                }

                $expectedFiles = @(Get-ChildItem -LiteralPath $tmpDir -File | Sort-Object -Property Name)
                $actualFiles = @(Get-ChildItem -LiteralPath $generatedDir -File | Sort-Object -Property Name)
                $expectedNames = @($expectedFiles | ForEach-Object { $_.Name })
                $actualNames = @($actualFiles | ForEach-Object { $_.Name })

                $mismatches = New-Object System.Collections.Generic.List[string]
                foreach ($name in $expectedNames) {
                    if ($name -notin $actualNames) {
                        $mismatches.Add("missing: $name")
                    }
                }
                foreach ($name in $actualNames) {
                    if ($name -notin $expectedNames) {
                        $mismatches.Add("extra: $name")
                    }
                }
                foreach ($file in $expectedFiles) {
                    $actualPath = Join-Path $generatedDir $file.Name
                    if (-not (Test-Path -LiteralPath $actualPath -PathType Leaf)) {
                        continue
                    }
                    $expectedText = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n"
                    $actualText = [System.IO.File]::ReadAllText($actualPath, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n"
                    if ($expectedText -cne $actualText) {
                        $mismatches.Add("diff: $($file.Name)")
                    }
                }

                if ($mismatches.Count -gt 0) {
                    Write-Host "Generated TypeScript types in src/shared/api/generated/ are out of date:" -ForegroundColor Red
                    foreach ($item in $mismatches) {
                        Write-Host "  - $item" -ForegroundColor Red
                    }
                    Write-Host "Run: cargo test -p lark-core --test export_ts -- --ignored" -ForegroundColor Yellow
                    $global:LASTEXITCODE = 1
                    return
                }

                Write-Host "All $($expectedFiles.Count) generated TypeScript files are up to date." -ForegroundColor Green
                $global:LASTEXITCODE = 0
            } finally {
                if ($null -eq $prevExportDir) {
                    Remove-Item Env:TS_RS_EXPORT_DIR -ErrorAction SilentlyContinue
                } else {
                    $env:TS_RS_EXPORT_DIR = $prevExportDir
                }
                if (Test-Path -LiteralPath $tmpDir) {
                    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } finally {
        Pop-Location
    }
}

if (-not $SkipFrontend) {
    Push-Location $RepoRoot
    try {
        Invoke-Step 'Frontend Biome check' {
            bun run lint
        }

        Invoke-Step 'Frontend typecheck' {
            bun run typecheck
        }

        if ($hasLocalTs) {
            Invoke-Step 'Frontend typecheck (local-modules)' {
                bun x tsc --noEmit -p src/modules/local/tsconfig.json
            }
        }

        if (-not $SkipTests -and (Test-Path -LiteralPath (Join-Path $RepoRoot 'tests\unit') -PathType Container)) {
            Invoke-Step 'Frontend unit tests' {
                bun test tests/unit
            }
        }
    } finally {
        Pop-Location
    }
}

Write-FileLengthReport -RootPath $RepoRoot -Threshold 450 -Top 10

Write-Host "`nQuick check completed." -ForegroundColor Green
