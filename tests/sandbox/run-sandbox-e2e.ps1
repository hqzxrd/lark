$ErrorActionPreference = 'Stop'

# Executed INSIDE Windows Sandbox (disposable clean Windows 11 VM with zero host impact).
# Comprehensive 22-case real-OS + live-UI correctness, responsiveness, WFP & speed suite against
# the hardened production release binaries (zero VC++ DLLs, zero test-hooks, real SYSTEM service,
# real WebView2, real mihomo.exe, real Windows Registry, real WFP BFE & Windows Defender Firewall).

$script:larkDir = "C:\LarkTest\bin"
$reportDir = "C:\LarkTest\results"
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
$reportPath = Join-Path $reportDir "sandbox-report.json"
$logPath = Join-Path $reportDir "sandbox-console.log"
Start-Transcript -Path $logPath -Force | Out-Null

$script:results = [System.Collections.Generic.List[object]]::new()
$script:liveProc = $null
$script:liveWs = $null

$libDir = Join-Path $PSScriptRoot "lib"
. (Join-Path $libDir "harness.ps1")
. (Join-Path $libDir "cdp-helpers.ps1")
. (Join-Path $libDir "scenarios-bootstrap.ps1")
. (Join-Path $libDir "scenarios-live-traffic.ps1")
. (Join-Path $libDir "scenarios-live-ui.ps1")
. (Join-Path $libDir "scenarios-system-wfp.ps1")

Import-SandboxNativeHelpers -LibDir $libDir

# Build exact UTF-16 Cyrillic + spaces path (`C:\Lark Тест\Моя Папка`) safely in PowerShell 5.1.
$cyrillicDir = "C:\Lark " + ([char]0x0422) + ([char]0x0435) + ([char]0x0441) + ([char]0x0442) + "\" +
               ([char]0x041C) + ([char]0x043E) + ([char]0x044F) + " " +
               ([char]0x041F) + ([char]0x0430) + ([char]0x043F) + ([char]0x043A) + ([char]0x0430)
$movedDir = "C:\LarkMoved"
$protectedDir = "C:\Program Files\LarkProtectedTest"
$sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value

# Phase 1 (Checks 1-7): Install, validation, DoS, relocation, storm, Program Files, corrupt config.
Invoke-BootstrapScenarios `
    -CyrillicDir $cyrillicDir `
    -MovedDir $movedDir `
    -ProtectedDir $protectedDir `
    -Sid $sid

# Phase 2 (Checks 8-16b): Live-UI Connect, routing, speed, stress, navigation, watchdog & faults.
Initialize-LiveSandboxWorkspace -MovedDir $movedDir
$bench = New-Object SandboxTrafficBench
$bench.Start(19999, 19998)

try {
    Invoke-LiveTrafficScenarios -MovedDir $movedDir -Bench $bench
    Invoke-LiveUiAndFaultScenarios -MovedDir $movedDir
} finally {
    $bench.Dispose()
    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
}

# Phase 3 (Checks 17-20): Service crash recovery, real kernel WFP, uninstall, SCM loop & CLI hardening.
Invoke-SystemAndWfpScenarios -MovedDir $movedDir -Sid $sid

Write-SandboxReport -ReportPath $reportPath
Stop-Transcript | Out-Null
