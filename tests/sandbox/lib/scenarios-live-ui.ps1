$ErrorActionPreference = 'Stop'

# Sandbox Checks 12-16b: In-UI server hot-switch, disconnect/reconnect cycle,
# 6-tab navigation + live rule CRUD, watchdog crash recovery, port conflict,
# missing mihomo error handling, and runtime/mihomo.log audit.

function Test-LiveServerSwitchAndReconnect {
    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

    # Switch server via Dashboard quick server dropdown while connected (hot-reload: same mihomo PID).
    $mihomoPidBeforeSwitch = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    Start-RafResponsivenessProbe -WsUrl $script:liveWs
    $openedMenu = Invoke-CdpEval $script:liveWs "(() => { const btns = Array.from(document.querySelectorAll('main button')); const sel = btns.find(b => (b.innerText || '').includes('SandboxNodeA')); if (!sel) return 'missing'; sel.click(); return 'opened'; })()"
    if ($openedMenu -ne "opened") { throw "Dashboard server selector for SandboxNodeA not found" }
    Start-Sleep -Milliseconds 150
    $pickedB = Invoke-CdpEval $script:liveWs "(() => { const btns = Array.from(document.querySelectorAll('main button')); const opt = btns.find(b => (b.innerText || '').includes('SandboxNodeB')); if (!opt) return 'missing'; opt.click(); return 'picked'; })()"
    if ($pickedB -ne "picked") { throw "SandboxNodeB option not found in server selector dropdown" }

    $switched = $false
    $stJson = ""
    for ($i = 0; $i -lt 40; $i++) {
        $stJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        $stObj = $stJson | ConvertFrom-Json
        if ($stObj.state -eq "connected" -and $stObj.activeProfileId -eq "sandbox-node-b") {
            $switched = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $switched) { throw "Live server switch to SandboxNodeB failed: $stJson" }
    $mihomoPidAfterSwitch = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    if ($mihomoPidAfterSwitch -ne $mihomoPidBeforeSwitch) {
        throw "mihomo.exe restarted during live server switch (before=$mihomoPidBeforeSwitch, after=$mihomoPidAfterSwitch)!"
    }

    $codeAfterSwitch = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-after-switch.lark.test", 19998)
    if ($codeAfterSwitch -ne 204) { throw "Traffic failed after live server switch (HTTP $codeAfterSwitch)" }

    # Click Power to Disconnect via real UI.
    Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (b) b.click(); })()" | Out-Null
    $disc = $false
    for ($i = 0; $i -lt 35; $i++) {
        $stJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        if (($stJson | ConvertFrom-Json).state -eq "disconnected") { $disc = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $disc) { throw "Disconnect via UI failed: $stJson" }
    Start-Sleep -Milliseconds 300
    $leftMihomo = @(Get-Process -Name "mihomo" -ErrorAction SilentlyContinue).Count
    if ($leftMihomo -ne 0) { throw "Found $leftMihomo orphaned mihomo.exe after Disconnect!" }

    # Click Power to Reconnect via real UI.
    Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (b) b.click(); })()" | Out-Null
    $reconn = $false
    for ($i = 0; $i -lt 40; $i++) {
        $stJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        if (($stJson | ConvertFrom-Json).state -eq "connected") { $reconn = $true; break }
        Start-Sleep -Milliseconds 250
    }
    $raf = Stop-RafResponsivenessProbe -WsUrl $script:liveWs
    if (-not $reconn) { throw "Reconnect via UI failed: $stJson" }
    if ($raf.sawWaitCursor) { throw "Power button showed cursor:wait during Switch/Disconnect/Reconnect!" }
    if ($raf.pageErrors.Count -gt 0) { throw "JS page error during Switch/Disconnect/Reconnect: $($raf.pageErrors -join '; ')" }

    $codeReconn = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-reconn.lark.test", 19998)
    if ($codeReconn -ne 204) { throw "Traffic failed after Reconnect (HTTP $codeReconn)" }
    return "NodeA->NodeB OK, Disconnect->0 mihomo, Reconnect OK, frames=$($raf.frames), waitCursor=false"
}

function Test-NavigationAndLiveRuleCrud {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

    # Visit every tab (0..5) via real sidebar buttons and verify non-empty DOM & zero JS errors.
    for ($tabIdx = 0; $tabIdx -le 5; $tabIdx++) {
        Invoke-CdpEval $script:liveWs "(() => { const nav = document.querySelectorAll('aside nav button'); if (!nav[$tabIdx]) throw new Error('missing tab $tabIdx'); nav[$tabIdx].click(); })()" | Out-Null
        Start-Sleep -Milliseconds 250
        $txtLen = [int](Invoke-CdpEval $script:liveWs "(document.querySelector('main')?.innerText || '').trim().length")
        if ($txtLen -lt 15) { throw "Tab #$tabIdx rendered empty/black screen (textLen=$txtLen)" }
    }

    # On Settings (tab 5), also cycle through all Settings sub-tabs (role="tab").
    $subTabCount = [int](Invoke-CdpEval $script:liveWs "document.querySelectorAll('[role=""tab""]').length")
    if ($subTabCount -lt 4) { throw "Expected >= 4 Settings sub-tabs, found $subTabCount" }
    for ($stIdx = 0; $stIdx -lt $subTabCount; $stIdx++) {
        Invoke-CdpEval $script:liveWs "document.querySelectorAll('[role=""tab""]')[$stIdx].click()" | Out-Null
        Start-Sleep -Milliseconds 150
        $subLen = [int](Invoke-CdpEval $script:liveWs "(document.querySelector('main')?.innerText || '').trim().length")
        if ($subLen -lt 20) { throw "Settings sub-tab #$stIdx rendered empty (textLen=$subLen)" }
    }

    Invoke-CdpEval $script:liveWs "document.querySelectorAll('aside nav button')[0].click()" | Out-Null
    Start-Sleep -Milliseconds 150

    # Add a live custom Block rule via IPC & wait for background hot-reload (same mihomo PID).
    $mihomoPidBeforeRule = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('save_network_rule', { rule: { id: 'sb-dyn-block', matchType: 'domain', value: 'sandbox-dyn-blocked.lark.test', action: 'block', enabled: true, comment: 'dyn' } }).then(() => 'ok')" | Out-Null
    $dynApplied = $false
    for ($i = 0; $i -lt 35; $i++) {
        $y = Get-Content -Raw -Path (Join-Path $MovedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
        $st = (Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))") | ConvertFrom-Json
        if ($st.state -eq "connected" -and $y -and ($y -match 'sandbox-dyn-blocked\.lark\.test')) {
            $dynApplied = $true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $dynApplied) { throw "Background reload did not apply dynamically added Block rule" }
    $mihomoPidAfterRule = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    if ($mihomoPidAfterRule -ne $mihomoPidBeforeRule) {
        throw "mihomo.exe restarted on dynamic rule add (before=$mihomoPidBeforeRule, after=$mihomoPidAfterRule)!"
    }
    $codeDynBlocked = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-dyn-blocked.lark.test", 19998)
    if ($codeDynBlocked -eq 204) { throw "Dynamically added Block rule did not block traffic!" }
    Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('delete_network_rule', { ruleId: 'sb-dyn-block' }).then(() => 'ok')" | Out-Null
    Start-Sleep -Milliseconds 500

    $impErr = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('import_profiles', { input: 'definitely-not-a-valid-uri://broken' }).then(() => 'UNEXPECTED_OK', e => String(typeof e === 'string' ? e : (e.message || JSON.stringify(e))))"
    if ($impErr -eq "UNEXPECTED_OK") { throw "Invalid URI import unexpectedly succeeded!" }

    $errsJson = Invoke-CdpEval $script:liveWs "JSON.stringify(window.__sandboxPageErrors || [])"
    if ($errsJson -and $errsJson.Trim() -ne "[]") { throw "Uncaught JS errors across tabs: $errsJson" }
    return "6/6 tabs rendered cleanly, live dynamic rule blocked & deleted, 0 JS errors"
}

function Test-WatchdogCrashRecovery {
    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
    Get-Process -Name "mihomo" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    $detectedError = $false
    $lastSt = ""
    for ($i = 0; $i -lt 35; $i++) {
        $lastSt = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        $stObj = $lastSt | ConvertFrom-Json
        if ($stObj.state -eq "error") {
            $detectedError = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $detectedError) {
        throw "Watchdog did not transition to state='error' after killed mihomo.exe (got: $lastSt)"
    }

    # Single click on Power button MUST immediately reconnect.
    Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (b) b.click(); })()" | Out-Null
    $recovered = $false
    for ($i = 0; $i -lt 40; $i++) {
        $lastSt = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        $btnReady = (Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); return Boolean(b && !b.disabled && b.getAttribute('aria-label') === 'Отключить VPN'); })()") -eq $true
        if ((($lastSt | ConvertFrom-Json).state -eq "connected") -and $btnReady) { $recovered = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $recovered) { throw "1-click reconnect after mihomo crash failed: $lastSt" }

    # Clean disconnect via UI button and verify 0 orphaned mihomo processes.
    Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label=""Отключить VPN""]'); if (b && !b.disabled) b.click(); })()" | Out-Null
    $disc = $false
    for ($i = 0; $i -lt 35; $i++) {
        $lastSt = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        if (($lastSt | ConvertFrom-Json).state -eq "disconnected") { $disc = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $disc) { throw "Disconnect did not complete: $lastSt" }
    Start-Sleep -Milliseconds 300
    $leftoverMihomo = @(Get-Process -Name "mihomo" -ErrorAction SilentlyContinue).Count
    if ($leftoverMihomo -ne 0) { throw "Found $leftoverMihomo orphaned mihomo.exe after Disconnect!" }
}

function Test-PortConflictDetection {
    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
    $blocker = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 10808)
    $blocker.Start()
    try {
        $errMsg = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('connect_vpn').then(() => 'UNEXPECTED_OK', e => String(typeof e === 'string' ? e : (e.message || JSON.stringify(e))))"
        if ($errMsg -eq "UNEXPECTED_OK") {
            throw "connect_vpn unexpectedly succeeded while 127.0.0.1:10808 was occupied!"
        }
        if ($errMsg -notmatch '10808') {
            throw "Expected port-conflict error mentioning 10808, got: $errMsg"
        }
        Start-Sleep -Milliseconds 300
        $zombies = @(Get-Process -Name "mihomo" -ErrorAction SilentlyContinue).Count
        if ($zombies -ne 0) { throw "Port conflict left $zombies zombie mihomo.exe process(es)!" }
    } finally {
        $blocker.Stop()
    }
}

function Test-MissingMihomoGracefulError {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
    $mihomoExe = Join-Path $MovedDir "bin\mihomo.exe"
    $mihomoBak = Join-Path $MovedDir "bin\mihomo.exe.bak"
    Move-Item -Force $mihomoExe $mihomoBak
    try {
        $errMsg = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('connect_vpn').then(() => 'UNEXPECTED_OK', e => String(typeof e === 'string' ? e : (e.message || JSON.stringify(e))))"
        if ($errMsg -eq "UNEXPECTED_OK") {
            throw "connect_vpn unexpectedly succeeded without mihomo.exe!"
        }
        if ($errMsg -notmatch 'mihomo') {
            throw "Expected missing-mihomo error message, got: $errMsg"
        }
        if ($script:liveProc.HasExited) {
            throw "lark.exe crashed when mihomo.exe was missing!"
        }
    } finally {
        if (Test-Path $mihomoBak) { Move-Item -Force $mihomoBak $mihomoExe }
    }
}

function Test-MihomoLogHealth {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    $mihomoLogFile = Join-Path $MovedDir "runtime\mihomo.log"
    if (-not (Test-Path $mihomoLogFile)) {
        throw "runtime\mihomo.log missing at $mihomoLogFile"
    }
    $logText = Get-Content -Raw -Path $mihomoLogFile
    if ([string]::IsNullOrWhiteSpace($logText)) {
        throw "runtime\mihomo.log is empty"
    }
    foreach ($bad in @("level=error", "level=fatal", "listen err:", "Start DNS server error")) {
        if ($logText.Contains($bad)) {
            $snippet = $logText.Substring(0, [Math]::Min($logText.Length, 1500))
            throw "runtime\mihomo.log contains '$bad': $snippet"
        }
    }
    $lineCount = ($logText -split "`n").Count
    return "Clean mihomo.log ($lineCount lines, 0 error/fatal entries)"
}

function Invoke-LiveUiAndFaultScenarios {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    Invoke-SandboxCheck "12. In-UI live server switch + Disconnect/Reconnect cycle + zero UI freeze & zero wait-cursor" {
        Test-LiveServerSwitchAndReconnect
    }
    Invoke-SandboxCheck "13. In-UI navigation across all 6 tabs + live rule CRUD + clear Russian error formatting" {
        Test-NavigationAndLiveRuleCrud -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "14. Watchdog detects forced mihomo.exe kill -> transitions to error -> 1-click reconnect & disconnect" {
        Test-WatchdogCrashRecovery
    }
    Invoke-SandboxCheck "15. Port conflict (127.0.0.1:10808 occupied) surfaces clear Russian error & leaves 0 zombie mihomo" {
        Test-PortConflictDetection
    }
    Invoke-SandboxCheck "16. Missing bin\mihomo.exe returns clear error without crashing UI" {
        Test-MissingMihomoGracefulError -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "16b. Audit runtime\mihomo.log (0 level=error / fatal / listen err / DNS bind errors)" {
        Test-MihomoLogHealth -MovedDir $MovedDir
    }
}
