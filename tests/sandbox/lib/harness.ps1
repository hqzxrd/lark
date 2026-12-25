$ErrorActionPreference = 'Stop'

# Shared harness utilities for Windows Sandbox E2E verification.
# Dot-sourced by run-sandbox-e2e.ps1; uses script-scoped $script:larkDir and $script:results.

function Invoke-SandboxCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $note = & $Action
        $sw.Stop()
        $noteStr = if ($note -is [string] -and $note.Trim().Length -gt 0) { $note.Trim() } else { $null }
        $script:results.Add([pscustomobject]@{
            name   = $Name
            status = "PASS"
            ms     = $sw.ElapsedMilliseconds
            note   = $noteStr
            error  = $null
        })
        if ($noteStr) {
            Write-Host "[PASS] $Name ($($sw.ElapsedMilliseconds)ms) -- $noteStr" -ForegroundColor Green
        } else {
            Write-Host "[PASS] $Name ($($sw.ElapsedMilliseconds)ms)" -ForegroundColor Green
        }
    } catch {
        $sw.Stop()
        $script:results.Add([pscustomobject]@{
            name   = $Name
            status = "FAIL"
            ms     = $sw.ElapsedMilliseconds
            note   = $null
            error  = $_.Exception.Message
        })
        Write-Host "[FAIL] $Name : $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Copy-LarkFolder {
    param(
        [Parameter(Mandatory = $true)][string]$Dest
    )

    if (Test-Path $Dest) { Remove-Item -Recurse -Force $Dest }
    Copy-Item -Recurse -Force $script:larkDir $Dest
    foreach ($base in @("lark-service", "lark")) {
        $newBin = Join-Path $Dest "$base.new.exe"
        $curBin = Join-Path $Dest "$base.exe"
        if (Test-Path $newBin) {
            Move-Item -Force $newBin $curBin
        }
    }
    foreach ($sub in @("config", "runtime")) {
        $p = Join-Path $Dest $sub
        if (Test-Path $p) { Remove-Item -Recurse -Force $p }
    }
}

function Stop-AllLarkUi {
    Get-Process -Name "lark", "mihomo" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 350
}

function Import-SandboxNativeHelpers {
    param(
        [Parameter(Mandatory = $true)][string]$LibDir
    )

    $csPaths = @(
        (Join-Path $LibDir "Win32Cdp.cs"),
        (Join-Path $LibDir "TrafficBenchServer.cs"),
        (Join-Path $LibDir "TrafficBenchClient.cs")
    )
    Add-Type -Path $csPaths -ReferencedAssemblies @("System.dll", "System.Core.dll")
}

function Write-SandboxReport {
    param(
        [Parameter(Mandatory = $true)][string]$ReportPath
    )

    $failed = @($script:results | Where-Object { $_.status -eq "FAIL" }).Count
    $summary = [pscustomobject]@{
        timestamp = (Get-Date).ToString("o")
        passed    = @($script:results | Where-Object { $_.status -eq "PASS" }).Count
        failed    = $failed
        checks    = $script:results
    }
    $tmpReport = "$ReportPath.tmp"
    $summary | ConvertTo-Json -Depth 5 | Set-Content -Path $tmpReport -Encoding UTF8
    Move-Item -Force $tmpReport $ReportPath
    Write-Host "`nReport saved to $ReportPath (passed=$($summary.passed), failed=$failed)"
}
