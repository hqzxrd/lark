$ErrorActionPreference = 'Stop'

# Sandbox Checks 8-11: Live-UI Connect, real packet routing, throughput/SHA-256
# integrity benchmark, and 24x concurrent parallel streams stress test.

function Initialize-LiveSandboxWorkspace {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    # Plant a Sandbox hosts entry for the custom DIRECT domain (`sandbox-direct.lark.test`)
    # so DIRECT hosts resolution returns HTTP 204 inside the offline VM, while `sandbox-test.ru`
    # remains external and flips cleanly into SOCKS5 upstream when RU->Direct is OFF.
    $hostsFile = "$env:WINDIR\System32\drivers\etc\hosts"
    Add-Content -Path $hostsFile -Value "`r`n127.0.0.1 sandbox-direct.lark.test`r`n"

    $movedCfgDir = Join-Path $MovedDir "config"
    $movedProfDir = Join-Path $movedCfgDir "profiles"
    New-Item -ItemType Directory -Force -Path $movedProfDir | Out-Null

    '{"id":"sandbox-node-a","name":"SandboxNodeA","protocol":"socks5","server":"127.0.0.1","port":19999,"supportsIpv6":false,"extraFields":{},"updatedAt":"2026-01-01T00:00:00Z"}' |
        Set-Content -Path (Join-Path $movedProfDir "sandbox-node-a.json") -Encoding UTF8
    '{"id":"sandbox-node-b","name":"SandboxNodeB","protocol":"socks5","server":"127.0.0.1","port":19999,"supportsIpv6":false,"extraFields":{},"updatedAt":"2026-01-01T00:00:00Z"}' |
        Set-Content -Path (Join-Path $movedProfDir "sandbox-node-b.json") -Encoding UTF8
    '{"activeProfileId":"sandbox-node-a","standardPort":10808,"strictPort":10809,"ruDirect":true,"blockQuic":true}' |
        Set-Content -Path (Join-Path $movedCfgDir "settings.json") -Encoding UTF8
    @"
[
  {"id":"sb-direct","matchType":"domain","value":"sandbox-direct.lark.test","action":"direct","enabled":true,"comment":"Sandbox direct bypass"},
  {"id":"sb-block","matchType":"domain","value":"sandbox-blocked.lark.test","action":"block","enabled":true,"comment":"Sandbox reject"}
]
"@ | Set-Content -Path (Join-Path $movedCfgDir "rules.json") -Encoding UTF8
}

function Test-LiveUiConnectAndProxyCleanup {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    Stop-AllLarkUi
    $inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $inetKey -Name "ProxyServer" -Value "127.0.0.1:10808" -Type String -Force

    $script:liveProc = Start-LarkWithCdp -Dir $MovedDir -Port 9299
    $script:liveWs = Wait-ForLarkCdpPage -Proc $script:liveProc -Port 9299 -TimeoutSec 25
    Wait-ForReactMounted -WsUrl $script:liveWs -TimeoutSec 15
    Install-SandboxErrorProbe -WsUrl $script:liveWs

    # Verify real SYSTEM LarkHelperService Named Pipe handshake succeeded.
    $svcJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_service_status').then(s => JSON.stringify(s))"
    $svcSt = $svcJson | ConvertFrom-Json
    if (-not $svcSt.installed -or -not $svcSt.running -or -not $svcSt.pipeConnected) {
        throw "Expected live SYSTEM service pipeConnected=true, got: $svcJson"
    }

    Start-RafResponsivenessProbe -WsUrl $script:liveWs
    $clicked = Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (!b) return 'missing'; b.click(); return b.getAttribute('aria-label'); })()"
    if ($clicked -eq "missing") { throw "Power VPN button not found in DOM" }

    # Immediately interact with sidebar tabs while connecting to verify UI never blocks.
    Start-Sleep -Milliseconds 120
    Invoke-CdpEval $script:liveWs "(() => { const nav = document.querySelectorAll('aside nav button'); if (nav[2]) nav[2].click(); })()" | Out-Null
    Start-Sleep -Milliseconds 120
    Invoke-CdpEval $script:liveWs "(() => { const nav = document.querySelectorAll('aside nav button'); if (nav[0]) nav[0].click(); })()" | Out-Null

    $connected = $false
    $lastStateJson = ""
    for ($i = 0; $i -lt 45; $i++) {
        $lastStateJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        $stObj = $lastStateJson | ConvertFrom-Json
        if ($stObj.state -eq "connected") { $connected = $true; break }
        if ($stObj.state -eq "error") { throw "Connect entered error state: $lastStateJson" }
        Start-Sleep -Milliseconds 250
    }
    $raf = Stop-RafResponsivenessProbe -WsUrl $script:liveWs
    if (-not $connected) { throw "Timed out waiting for connected state: $lastStateJson" }
    if ($raf.sawWaitCursor) { throw "Power button showed cursor:wait during Connect!" }
    if ($raf.pageErrors.Count -gt 0) { throw "JS page error during Connect: $($raf.pageErrors -join '; ')" }
    if ($raf.frames -lt 5) { throw "UI main thread did not paint frames during Connect (frames=$($raf.frames))" }

    $mihomoProcs = @(Get-Process -Name "mihomo" -ErrorAction SilentlyContinue)
    if ($mihomoProcs.Count -lt 1) { throw "mihomo.exe is not running after Connect!" }

    $proxyEnableAfter = (Get-ItemProperty -Path $inetKey -Name "ProxyEnable" -ErrorAction Stop).ProxyEnable
    if ($proxyEnableAfter -ne 0) {
        throw "Poisoned HKCU ProxyEnable remained $proxyEnableAfter instead of being auto-cleared to 0!"
    }
    return "frames=$($raf.frames), maxGap=$($raf.maxGapMs)ms, waitCursor=false, ProxyEnable=0"
}

function Assert-GeneratedMihomoYamlRules {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    $yamlText = Get-Content -Raw -Path (Join-Path $MovedDir "runtime\mihomo.yaml")
    foreach ($expectedRule in @(
        "DOMAIN-SUFFIX,ru,DIRECT",
        "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
        "GEOIP,RU,DIRECT,no-resolve",
        "GEOIP,private,DIRECT,no-resolve",
        "enhanced-mode: normal",
        "respect-rules: true",
        "tls://1.1.1.1",
        "https://1.1.1.1/dns-query"
    )) {
        if ($yamlText -notmatch [regex]::Escape($expectedRule)) {
            throw "Generated runtime\mihomo.yaml missing '$expectedRule'"
        }
    }
    if ($yamlText -match 'listen:\s*127\.0\.0\.1:53') {
        throw "runtime\mihomo.yaml bound port 53 while protectedDns is disabled!"
    }
    if ($yamlText -match '-\s*77\.88\.8\.8\b') {
        throw "runtime\mihomo.yaml still contains plaintext 77.88.8.8!"
    }
}

function Assert-PacketRoutingMatrix {
    param([Parameter(Mandatory = $true)][SandboxTrafficBench]$Bench)

    $Bench.ResetCounters()

    # 9a. Foreign domain MUST go through VPN upstream (SOCKS5 on 19999).
    $codeForeign = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-foreign.lark.test", 19998)
    if ($codeForeign -ne 204) { throw "Foreign domain via VPN failed (HTTP $codeForeign)" }
    if (-not $Bench.SawUpstreamTarget("sandbox-foreign.lark.test")) {
        throw "Foreign domain did NOT traverse VPN upstream!"
    }

    # 9b. Private IP (GEOIP,private,DIRECT) MUST succeed DIRECT (204) without entering VPN upstream.
    $codePrivDirect = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "127.0.0.1", 19998)
    if ($codePrivDirect -ne 204) { throw "Private IP DIRECT bypass failed (HTTP $codePrivDirect)" }
    if ($Bench.SawUpstreamTarget("127.0.0.1")) {
        throw "Private IP 127.0.0.1 LEAKED into VPN upstream instead of GEOIP,private,DIRECT!"
    }

    # 9c. .ru domain with RU->Direct ON MUST bypass VPN upstream.
    $null = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-test.ru", 19998)
    if ($Bench.SawUpstreamTarget("sandbox-test.ru")) {
        throw ".ru domain LEAKED into VPN upstream while RU -> Direct was ON!"
    }

    # 9d. Custom Direct rule MUST succeed DIRECT (204) and bypass VPN upstream.
    $codeDirect = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-direct.lark.test", 19998)
    if ($codeDirect -ne 204) { throw "Custom Direct hosts domain failed (HTTP $codeDirect)" }
    if ($Bench.SawUpstreamTarget("sandbox-direct.lark.test")) {
        throw "Custom Direct domain went through VPN upstream instead of DIRECT!"
    }

    # 9e. Custom Block rule MUST be rejected inside mihomo.
    $hitsBeforeBlock = $Bench.HttpHits
    $codeBlocked = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-blocked.lark.test", 19998)
    if ($codeBlocked -eq 204) { throw "Blocked domain unexpectedly returned HTTP 204!" }
    if ($Bench.SawUpstreamTarget("sandbox-blocked.lark.test")) {
        throw "Blocked domain reached VPN upstream!"
    }
    if ($Bench.HttpHits -ne $hitsBeforeBlock) {
        throw "Blocked domain reached target HTTP server!"
    }
}

function Test-PacketRoutingAndLiveRuToggle {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][SandboxTrafficBench]$Bench
    )

    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

    Assert-GeneratedMihomoYamlRules -MovedDir $MovedDir
    Assert-PacketRoutingMatrix -Bench $Bench

    # 9f. Toggle RU -> Direct OFF in real Dashboard UI while connected -> hot-reload (same mihomo PID).
    $mihomoPidBeforeRu = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    $toggledOff = Invoke-CdpEval $script:liveWs "(() => { const s = document.querySelector('button[aria-label=""RU Direct""]'); if (!s) return 'missing'; s.click(); return 'clicked'; })()"
    if ($toggledOff -ne "clicked") { throw "RU Direct switch not found in Dashboard DOM" }

    $reloadedOff = $false
    for ($i = 0; $i -lt 35; $i++) {
        $y = Get-Content -Raw -Path (Join-Path $MovedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
        $st = (Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))") | ConvertFrom-Json
        if ($st.state -eq "connected" -and $y -and ($y -notmatch 'DOMAIN-SUFFIX,ru,DIRECT')) {
            $reloadedOff = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $reloadedOff) { throw "Toggling RU -> Direct OFF did not reload mihomo.yaml without RU rules" }
    $mihomoPidAfterRuOff = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    if ($mihomoPidAfterRuOff -ne $mihomoPidBeforeRu) {
        throw "mihomo.exe restarted on RU->Direct OFF toggle (before=$mihomoPidBeforeRu, after=$mihomoPidAfterRuOff)!"
    }

    $Bench.ResetCounters()
    $codeRuProxied = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-test.ru", 19998)
    if ($codeRuProxied -ne 204) { throw ".ru domain via VPN (with RU->Direct OFF) failed (HTTP $codeRuProxied)" }
    if (-not $Bench.SawUpstreamTarget("sandbox-test.ru")) {
        throw ".ru domain did NOT route through VPN upstream after toggling RU -> Direct OFF!"
    }

    # Restore RU -> Direct back ON via real UI switch (still zero-downtime hot-reload).
    Invoke-CdpEval $script:liveWs "(() => { const s = document.querySelector('button[aria-label=""RU Direct""]'); if (s) s.click(); })()" | Out-Null
    for ($i = 0; $i -lt 35; $i++) {
        $y = Get-Content -Raw -Path (Join-Path $MovedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
        $st = (Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))") | ConvertFrom-Json
        if ($st.state -eq "connected" -and $y -and ($y -match 'DOMAIN-SUFFIX,ru,DIRECT')) { break }
        Start-Sleep -Milliseconds 300
    }
    $mihomoPidAfterRuOn = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
    if ($mihomoPidAfterRuOn -ne $mihomoPidBeforeRu) {
        throw "mihomo.exe restarted on RU->Direct ON restore (before=$mihomoPidBeforeRu, after=$mihomoPidAfterRuOn)!"
    }
    return "RU->Direct bypassed VPN, OFF routed RU->VPN (204), foreign->VPN (204), direct->DIRECT (204), block->REJECT, hot-reload PID=$mihomoPidBeforeRu"
}

function Test-ThroughputAndIntegrity {
    param([Parameter(Mandatory = $true)][SandboxTrafficBench]$Bench)

    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
    $Bench.ResetCounters()

    $dl = [SandboxTrafficBench]::DownloadViaHttpProxy("127.0.0.1", 10808, "sandbox-speed.lark.test", 19998, 32)
    if (-not $dl.Sha256Match) { throw "32MB HTTP download failed integrity check: $($dl.Error)" }
    if ($dl.MegaBytesPerSec -lt 10.0) { throw "32MB download throughput unexpectedly low: $([Math]::Round($dl.MegaBytesPerSec, 1)) MB/s" }

    $ul = [SandboxTrafficBench]::UploadViaSocks5Proxy("127.0.0.1", 10808, "sandbox-speed.lark.test", 19998, 8)
    if (-not $ul.Sha256Match) { throw "8MB SOCKS5 upload failed integrity check: $($ul.Error)" }
    if ($ul.MegaBytesPerSec -lt 5.0) { throw "8MB upload throughput unexpectedly low: $([Math]::Round($ul.MegaBytesPerSec, 1)) MB/s" }

    if ($Bench.ProxiedBytes -lt 40000000) {
        throw "Expected >= 40MB relayed through SOCKS5 upstream, saw $($Bench.ProxiedBytes) bytes"
    }

    # Wait up to 3s for mihomo /connections + /traffic WS to push totals into Dashboard DOM.
    $uiHasMb = $false
    $dashSnippet = ""
    for ($i = 0; $i -lt 12; $i++) {
        $dashSnippet = Invoke-CdpEval $script:liveWs "(document.getElementById('root')?.innerText || '').replace(/\s+/g, ' ')"
        if ($dashSnippet -match '\d+(\.\d+)?\s*MB') { $uiHasMb = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $uiHasMb) {
        throw "Dashboard traffic telemetry did not show MB after 40MB transfer! DOM: $dashSnippet"
    }

    $dlStr = "$([Math]::Round($dl.MegaBytesPerSec, 1)) MB/s ($([Math]::Round($dl.MegabitsPerSec, 0)) Mbps)"
    $ulStr = "$([Math]::Round($ul.MegaBytesPerSec, 1)) MB/s ($([Math]::Round($ul.MegabitsPerSec, 0)) Mbps)"
    return "DL 32MB=$dlStr [SHA256 OK], UL 8MB=$ulStr [SHA256 OK], UI shows MB"
}

function Test-ConcurrentStreamsStress {
    if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
    $conc = [SandboxTrafficBench]::RunConcurrentDownloads("127.0.0.1", 10808, "sandbox-concurrent.lark.test", 19998, 24, 1)
    if ($conc.Failed -ne 0 -or $conc.Succeeded -ne 24) {
        throw "Concurrent stress failed: ok=$($conc.Succeeded)/24, failed=$($conc.Failed), err=$($conc.FirstError)"
    }
    $mihomoMemMb = [Math]::Round(((Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).WorkingSet64 / 1MB), 1)
    if ($mihomoMemMb -gt 250) {
        throw "mihomo.exe memory usage unexpectedly high after 64MB load: ${mihomoMemMb}MB"
    }
    return "24/24 SHA256 OK at $([Math]::Round($conc.AggregateMBps, 1)) MB/s agg, mihomo RAM=${mihomoMemMb}MB"
}

function Invoke-LiveTrafficScenarios {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][SandboxTrafficBench]$Bench
    )

    Invoke-SandboxCheck "8. Live-UI Connect + SYSTEM service + auto-clear System Proxy + zero UI freeze / zero wait-cursor" {
        Test-LiveUiConnectAndProxyCleanup -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "9. Real routing correctness: RU->Direct bypass, foreign->VPN, custom Direct/Block & live UI RU toggle" {
        Test-PacketRoutingAndLiveRuToggle -MovedDir $MovedDir -Bench $Bench
    }
    Invoke-SandboxCheck "10. Speed & SHA-256 integrity: 32MB HTTP download + 8MB SOCKS5 upload + Dashboard MB UI" {
        Test-ThroughputAndIntegrity -Bench $Bench
    }
    Invoke-SandboxCheck "11. 24x concurrent parallel streams (24MB) SHA-256 stress & mihomo memory check" {
        Test-ConcurrentStreamsStress
    }
}
