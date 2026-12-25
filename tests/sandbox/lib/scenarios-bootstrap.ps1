$ErrorActionPreference = 'Stop'

# Sandbox Checks 1-7: Service install, mihomo validation, pipe DoS, relocation,
# single-instance storm, protected Program Files boot, and corrupt config recovery.

function Test-InstallFromCyrillicPath {
    param(
        [Parameter(Mandatory = $true)][string]$SvcCyr,
        [Parameter(Mandatory = $true)][string]$AppCyr,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    & $SvcCyr --install --caller-sid $Sid --caller-exe $AppCyr
    if ($LASTEXITCODE -ne 0) { throw "Exit code $LASTEXITCODE" }
    $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc.Status -ne "Running") { throw "Service status is $($svc.Status), expected Running" }
    $regExe = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Lark\Helper" -Name "AllowedCallerExe" -ErrorAction Stop).AllowedCallerExe
    if ($regExe -ne $AppCyr) { throw "HKLM AllowedCallerExe mismatch: got '$regExe', expected '$AppCyr'" }
}

function Test-MihomoConfigValidation {
    param([Parameter(Mandatory = $true)][string]$CyrillicDir)

    $mihomo = Join-Path $CyrillicDir "bin\mihomo.exe"
    if (-not (Test-Path $mihomo)) { throw "mihomo.exe missing at $mihomo" }
    $binDir = Join-Path $CyrillicDir "bin"
    $yamlPath = Join-Path $CyrillicDir "test-cyrillic.yaml"
    @"
mixed-port: 0
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: info
ipv6: false
geo-auto-update: false
listeners:
  - name: vpn-standard
    type: mixed
    port: 18080
    listen: 127.0.0.1
proxies:
  - name: LocalTest
    type: socks5
    server: 127.0.0.1
    port: 19999
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - LocalTest
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - GEOIP,private,DIRECT,no-resolve
  - GEOIP,RU,DIRECT,no-resolve
  - MATCH,PROXY
"@ | Set-Content -Path $yamlPath -Encoding UTF8
    $out = & $mihomo -t -d $binDir -f $yamlPath 2>&1
    if ($LASTEXITCODE -ne 0) { throw "mihomo -t failed ($LASTEXITCODE): $out" }
}

function Test-NamedPipeDosResilience {
    $slow = New-Object System.IO.Pipes.NamedPipeClientStream(".", "lark-privileged-v1", [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $slow.Connect(3000)
        Start-Sleep -Milliseconds 400
    } finally {
        $slow.Dispose()
    }

    for ($i = 0; $i -lt 10; $i++) {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "lark-privileged-v1", [System.IO.Pipes.PipeDirection]::InOut)
        try {
            $pipe.Connect(3000)
            $rejected = $false
            $gotResp = ""
            try {
                $writer = New-Object System.IO.StreamWriter($pipe)
                $writer.AutoFlush = $true
                $reader = New-Object System.IO.StreamReader($pipe)
                try { $writer.WriteLine('{"op":"healthCheck","proxifyreExePath":null}') } catch [System.IO.IOException] {}
                try {
                    $resp = $reader.ReadLine()
                    if ($null -eq $resp) {
                        $rejected = $true
                    } else {
                        $gotResp = $resp
                        if ($resp -match 'UNAUTHORIZED_CALLER') { $rejected = $true }
                    }
                } catch [System.IO.IOException] { $rejected = $true }
            } catch [System.IO.IOException] { $rejected = $true }
            if (-not $rejected) { throw "Attempt #$i was NOT rejected! resp='$gotResp'" }
        } finally {
            $pipe.Dispose()
        }
    }

    $svcAfter = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svcAfter.Status -ne "Running") { throw "Service wedged/stopped after DoS test ($($svcAfter.Status))" }
}

function Test-PortableRelocationAndUpgrade {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    Copy-LarkFolder -Dest $MovedDir
    $appMoved = Join-Path $MovedDir "lark.exe"
    $svcMoved = Join-Path $MovedDir "lark-service.exe"

    Disable-SandboxCdpPolicy
    $p = Start-Process -FilePath $appMoved -WorkingDirectory $MovedDir -PassThru
    Start-Sleep -Seconds 3
    $dump = [Win32Diag]::DumpProcessWindows($p.Id)
    $crashed = $p.HasExited
    Stop-AllLarkUi
    if ($crashed) { throw "Relocated lark.exe crashed on SERVICE_CALLER_MISMATCH" }
    if ($dump -match 'WIN: Error') { throw "Relocated lark.exe popped Error dialog: $dump" }

    & $svcMoved --install --caller-sid $Sid --caller-exe $appMoved
    if ($LASTEXITCODE -ne 0) { throw "Live reinstall to moved path failed (exit $LASTEXITCODE)" }
    $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc.Status -ne "Running") { throw "Upgraded service status is $($svc.Status)" }
    $regExe = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Lark\Helper" -Name "AllowedCallerExe" -ErrorAction Stop).AllowedCallerExe
    if ($regExe -ne $appMoved) { throw "HKLM AllowedCallerExe did not update to '$appMoved' (got '$regExe')" }

    # Also test 1-click staged lark-service.new.exe --replace-target live hot-swap while Running.
    $stagedMoved = Join-Path $MovedDir "lark-service.new.exe"
    Copy-Item -Force $svcMoved $stagedMoved
    & $stagedMoved --install --caller-sid $Sid --caller-exe $appMoved --replace-target $svcMoved
    if ($LASTEXITCODE -ne 0) { throw "1-click staged --replace-target update failed (exit $LASTEXITCODE)" }
    Remove-Item -Force $stagedMoved -ErrorAction SilentlyContinue
    $svc2 = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc2.Status -ne "Running") { throw "Service status after --replace-target is $($svc2.Status)" }
    $scmBin = (Get-CimInstance Win32_Service -Filter "Name='LarkHelperService'").PathName
    if ($scmBin -match 'lark-service\.new\.exe') {
        throw "SCM PathName still points to lark-service.new.exe instead of lark-service.exe: $scmBin"
    }
}

function Test-SingleInstanceLaunchStorm {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
    $appMoved = Join-Path $MovedDir "lark.exe"
    $procs = @()
    for ($i = 0; $i -lt 5; $i++) {
        $procs += Start-Process -FilePath $appMoved -WorkingDirectory $MovedDir -PassThru
    }
    Start-Sleep -Seconds 4
    $alive = @($procs | Where-Object { -not $_.HasExited })
    $exited = @($procs | Where-Object { $_.HasExited })
    $badExit = @($exited | Where-Object { $_.ExitCode -ne 0 })
    Stop-AllLarkUi

    if ($alive.Count -ne 1) {
        throw "Expected exactly 1 surviving lark.exe after 5x storm, got alive=$($alive.Count), exited=$($exited.Count)"
    }
    if ($badExit.Count -gt 0) {
        throw "Duplicate instance(s) exited with non-zero code: $(($badExit | ForEach-Object { $_.ExitCode }) -join ',')"
    }
}

function Test-ProtectedProgramFilesBoot {
    param([Parameter(Mandatory = $true)][string]$ProtectedDir)

    Stop-AllLarkUi
    Copy-LarkFolder -Dest $ProtectedDir
    try {
        $p = Start-LarkWithCdp -Dir $ProtectedDir -Port 9299
        $ws = Wait-ForLarkCdpPage -Proc $p -Port 9299 -TimeoutSec 25
        Wait-ForReactMounted -WsUrl $ws -TimeoutSec 15
        $stJson = Invoke-CdpEval $ws "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
        $st = $stJson | ConvertFrom-Json
        if ($st.portableWritable -ne $false) {
            throw "Expected portableWritable=false under Program Files, got $($st.portableWritable)"
        }
        $hasWarn = @($st.warnings | Where-Object { $_.code -eq "PORTABLE_NOT_WRITABLE" }).Count -ge 1
        if (-not $hasWarn) {
            throw "Expected PORTABLE_NOT_WRITABLE warning under Program Files, got: $stJson"
        }
    } finally {
        Stop-AllLarkUi
        Disable-SandboxCdpPolicy
        Remove-Item -Recurse -Force $ProtectedDir -ErrorAction SilentlyContinue
    }
}

function Test-CorruptConfigRecovery {
    Stop-AllLarkUi
    $corruptDir = "C:\LarkCorrupt"
    Copy-LarkFolder -Dest $corruptDir
    $cfgDir = Join-Path $corruptDir "config"
    $profDir = Join-Path $cfgDir "profiles"
    New-Item -ItemType Directory -Force -Path $profDir | Out-Null

    '{ "standardPort": 10808, BROKEN_JSON' | Set-Content -Path (Join-Path $cfgDir "settings.json") -Encoding UTF8
    '{{{ NOT VALID JSON' | Set-Content -Path (Join-Path $profDir "corrupt-profile.json") -Encoding UTF8
    '{"id":"valid-1","name":"ValidNode","protocol":"socks5","server":"127.0.0.1","port":1080,"supportsIpv6":false,"extraFields":{},"updatedAt":"2026-01-01T00:00:00Z"}' |
        Set-Content -Path (Join-Path $profDir "valid-1.json") -Encoding UTF8

    try {
        $p = Start-LarkWithCdp -Dir $corruptDir -Port 9299
        $ws = Wait-ForLarkCdpPage -Proc $p -Port 9299 -TimeoutSec 25
        Wait-ForReactMounted -WsUrl $ws -TimeoutSec 15
        $profsJson = Invoke-CdpEval $ws "window.__TAURI_INTERNALS__.invoke('list_profiles').then(p => JSON.stringify(p))"
        $profs = @($profsJson | ConvertFrom-Json)
        if ($profs.Count -ne 1 -or $profs[0].name -ne "ValidNode") {
            throw "Expected exactly 1 surviving profile 'ValidNode', got: $profsJson"
        }
    } finally {
        Stop-AllLarkUi
        Disable-SandboxCdpPolicy
    }
}

function Invoke-BootstrapScenarios {
    param(
        [Parameter(Mandatory = $true)][string]$CyrillicDir,
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$ProtectedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    Copy-LarkFolder -Dest $CyrillicDir
    $svcCyr = Join-Path $CyrillicDir "lark-service.exe"
    $appCyr = Join-Path $CyrillicDir "lark.exe"

    Invoke-SandboxCheck "1. Install LarkHelperService from Cyrillic + spaces path" {
        Test-InstallFromCyrillicPath -SvcCyr $svcCyr -AppCyr $appCyr -Sid $Sid
    }
    Invoke-SandboxCheck "2. Real mihomo.exe -t config validation from Cyrillic + spaces path" {
        Test-MihomoConfigValidation -CyrillicDir $CyrillicDir
    }
    Invoke-SandboxCheck "3. Named Pipe rejects unauthorized caller (all 10) & survives slowloris DoS" {
        Test-NamedPipeDosResilience
    }
    Invoke-SandboxCheck "4. Portable relocation (SERVICE_CALLER_MISMATCH) no deadlock + seamless reinstall" {
        Test-PortableRelocationAndUpgrade -MovedDir $MovedDir -Sid $Sid
    }
    Invoke-SandboxCheck "5. 5x simultaneous lark.exe launch storm leaves exactly 1 instance" {
        Test-SingleInstanceLaunchStorm -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "6. Protected C:\Program Files\ launch boots WebView2 & reports PORTABLE_NOT_WRITABLE" {
        Test-ProtectedProgramFilesBoot -ProtectedDir $ProtectedDir
    }
    Invoke-SandboxCheck "7. Corrupt settings.json & malformed profile JSON graceful boot + preserves UTF-8 BOM ValidNode" {
        Test-CorruptConfigRecovery
    }
}
