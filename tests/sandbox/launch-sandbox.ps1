param(
    [ValidateSet("base", "local")]
    [string]$Variant = "base",
    [switch]$Wait,
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'

$sandboxExe = Join-Path $env:WINDIR "System32\WindowsSandbox.exe"
if (-not (Test-Path $sandboxExe)) {
    Write-Host "Windows Sandbox is not enabled on this Windows 11 Pro machine yet." -ForegroundColor Yellow
    Write-Host "To enable it (one-time, requires Admin PowerShell + reboot):" -ForegroundColor Cyan
    Write-Host '  Enable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM" -All'
    exit 1
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$releaseDir = if ($Variant -eq "local") {
    Join-Path $repoRoot "release\lark-local"
} else {
    Join-Path $repoRoot "release\lark"
}
$resultsDir = Join-Path $PSScriptRoot "results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$reportPath = Join-Path $resultsDir "sandbox-report.json"
$logPath = Join-Path $resultsDir "sandbox-console.log"
if (Test-Path $reportPath) { Remove-Item -Force $reportPath }
if (Test-Path $logPath) { Remove-Item -Force $logPath }

$wsbPath = Join-Path $PSScriptRoot "lark-sandbox.generated.wsb"
$wsbContent = @"
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$releaseDir</HostFolder>
      <SandboxFolder>C:\LarkTest\bin</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$PSScriptRoot</HostFolder>
      <SandboxFolder>C:\LarkTest\scripts</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$resultsDir</HostFolder>
      <SandboxFolder>C:\LarkTest\results</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\LarkTest\scripts\run-sandbox-e2e.ps1</Command>
  </LogonCommand>
</Configuration>
"@

Set-Content -Path $wsbPath -Value $wsbContent -Encoding UTF8
Write-Host "Launching disposable Windows Sandbox for '$Variant' ($releaseDir)..."
Start-Process -FilePath $sandboxExe -ArgumentList "`"$wsbPath`""

if (-not $Wait) {
    Write-Host "Result JSON will be written to: $reportPath"
    exit 0
}

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $reportPath) {
        Start-Sleep -Milliseconds 500
        $raw = Get-Content -Raw -Path $reportPath
        Write-Host "`n=== Windows Sandbox Report ($Variant) ===" -ForegroundColor Cyan
        Write-Host $raw
        Get-Process -Name "WindowsSandboxClient", "WindowsSandbox", "WindowsSandboxRemoteSession" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        $parsed = $raw | ConvertFrom-Json
        if ($parsed.failed -gt 0) {
            if (Test-Path $logPath) {
                Write-Host "`n=== Sandbox Console Log ===" -ForegroundColor Yellow
                Get-Content -Raw -Path $logPath | Write-Host
            }
            exit 1
        }
        exit 0
    }
    Start-Sleep -Seconds 2
}

if (Test-Path $logPath) {
    Write-Host "`n=== Partial Sandbox Console Log ===" -ForegroundColor Yellow
    Get-Content -Raw -Path $logPath | Write-Host
}
Write-Host "ERROR: Timed out after ${TimeoutSeconds}s waiting for $reportPath" -ForegroundColor Red
exit 1
