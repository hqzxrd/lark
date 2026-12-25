$ErrorActionPreference = 'Stop'

# Sandbox Checks 17, 17b, 18, 19, 20: Crash recovery (NRPT + dirty-state),
# real kernel WFP ConnectedLeakGuard & transient reload shield, firewall cleanup
# on --uninstall, SCM torture loop, and fresh boot + production CLI hardening.

function Invoke-LarkPipeRpc {
    param([Parameter(Mandatory = $true)][string]$JsonLine)

    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "lark-privileged-v1", [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(5000)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($pipe, $utf8NoBom)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($pipe, $utf8NoBom)
        $writer.WriteLine($JsonLine)
        $respLine = $reader.ReadLine()
        if ([string]::IsNullOrWhiteSpace($respLine)) {
            throw "Empty Named Pipe response for request: $JsonLine"
        }
        $resp = $respLine | ConvertFrom-Json
        if ($resp.status -eq "error") {
            throw "Named Pipe RPC error ($($resp.code)): $($resp.message)"
        }
        return $resp
    } finally {
        $pipe.Dispose()
    }
}

function Get-LarkKernelWfpFilters {
    param([Parameter(Mandatory = $true)][string]$OutXml)

    if (Test-Path $OutXml) { Remove-Item -Force $OutXml }
    netsh wfp show filters file="$OutXml" | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $OutXml)) {
        throw "netsh wfp show filters failed (exit $LASTEXITCODE)"
    }
    [xml]$doc = Get-Content -Raw -Path $OutXml
    $allItems = @($doc.SelectNodes("//item[subLayerKey]"))
    $items = @($allItems | Where-Object { $_.subLayerKey -match '8e4c7a21-5b39-4d12-a91f-3c6e2b749f01' })
    return ,$items
}

function New-WfpProbeBinary {
    param([Parameter(Mandatory = $true)][string]$ProbeExe)

    Add-Type -OutputType ConsoleApplication -OutputAssembly $ProbeExe -ReferencedAssemblies @("System.dll") -TypeDefinition @"
using System;
using System.Net;
using System.Net.Sockets;

public static class WfpProbeApp {
    public static int Main(string[] args) {
        if (args.Length < 2) return 2;
        string host = args[0];
        int port = int.Parse(args[1]);
        try {
            using (var c = new TcpClient()) {
                var ar = c.BeginConnect(IPAddress.Parse(host), port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(2000)) return 3;
                c.EndConnect(ar);
                return 0;
            }
        } catch (SocketException se) {
            Console.WriteLine("SOCKET_ERR:" + (int)se.SocketErrorCode);
            return (int)se.SocketErrorCode;
        } catch (Exception ex) {
            Console.WriteLine("ERR:" + ex.Message);
            return 4;
        }
    }
}
"@
}

function Test-ServiceCrashRecovery {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    $nrptRoot = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
    $fakeRule = Join-Path $nrptRoot "Lark-NRPT-CrashTest"
    New-Item -Path $fakeRule -Force | Out-Null
    New-ItemProperty -Path $fakeRule -Name "Comment" -Value "Lark-NRPT-Managed" -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $fakeRule -Name "Version" -Value 2 -PropertyType DWord -Force | Out-Null

    $dirtyDir = Join-Path $MovedDir "runtime"
    New-Item -ItemType Directory -Force -Path $dirtyDir | Out-Null
    $dirtyFile = Join-Path $dirtyDir "dirty-state.json"
    '{"nrptActive":true,"interceptorActive":true,"proxifyreConfigPath":null,"updatedAt":"2026-01-01T00:00:00Z"}' |
        Set-Content -Path $dirtyFile -Encoding UTF8
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Lark\Helper" -Name "LastDirtyStatePath" -Value $dirtyFile

    Restart-Service -Name "LarkHelperService" -Force -ErrorAction Stop
    Start-Sleep -Seconds 1

    if (Test-Path $fakeRule) {
        throw "Orphaned Lark-NRPT-Managed key was NOT removed on service restart!"
    }
    $dirtyAfter = Get-Content -Raw -Path $dirtyFile | ConvertFrom-Json
    if ($dirtyAfter.nrptActive -ne $false -or $dirtyAfter.interceptorActive -ne $false) {
        throw "dirty-state.json was NOT reset on startup recovery: $(Get-Content -Raw $dirtyFile)"
    }
}

function Assert-WfpConnectedLeakGuardFilters {
    param([object[]]$ConnFilters)

    $connPermits = @($ConnFilters | Where-Object { $_.action.type -eq "FWP_ACTION_PERMIT" })
    $connBlocks = @($ConnFilters | Where-Object { $_.action.type -eq "FWP_ACTION_BLOCK" })
    $connBlockNames = @($connBlocks | ForEach-Object { [string]$_.displayData.name })

    if ($connPermits.Count -lt 4) {
        throw "Expected >= 4 loopback PERMIT filters in ConnectedLeakGuard, got $($connPermits.Count)"
    }
    foreach ($mustBlock in @(
        "Lark Kill-Switch DNS53 Out V4 (sandbox-wfp-probe)",
        "Lark Kill-Switch DNS53 Out V6 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 10.0.0.0/8 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN In V4 10.0.0.0/8 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 172.16.0.0/12 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 192.168.0.0/16 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 100.64.0.0/10 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 169.254.0.0/16 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V4 224.0.0.0/3 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V6 fc00::/7 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V6 fe80::/10 (sandbox-wfp-probe)",
        "Lark Kill-Switch LAN Out V6 ff00::/8 (sandbox-wfp-probe)"
    )) {
        if ($connBlockNames -notcontains $mustBlock) {
            throw "Kernel WFP ConnectedLeakGuard missing filter '$mustBlock' (found $($connBlockNames.Count) block filters)"
        }
    }
    if ($connBlockNames -contains "Lark Kill-Switch Out V4 (sandbox-wfp-probe)") {
        throw "ConnectedLeakGuard unexpectedly installed FullNonLoopback Out V4 wildcard block!"
    }
    return [pscustomobject]@{ BlockCount = $connBlocks.Count; PermitCount = $connPermits.Count }
}

function Assert-WfpTransientShieldFilters {
    param([object[]]$TransientFilters)

    $trBlockNames = @($TransientFilters | Where-Object { $_.action.type -eq "FWP_ACTION_BLOCK" } | ForEach-Object { [string]$_.displayData.name })
    foreach ($mustFull in @(
        "Lark Kill-Switch Out V4 (sandbox-wfp-transient)",
        "Lark Kill-Switch Out V6 (sandbox-wfp-transient)",
        "Lark Kill-Switch In V4 (sandbox-wfp-transient)",
        "Lark Kill-Switch In V6 (sandbox-wfp-transient)"
    )) {
        if ($trBlockNames -notcontains $mustFull) {
            throw "Kernel WFP transient reload shield missing filter '$mustFull'"
        }
    }
    return $trBlockNames.Count
}

function Invoke-WfpLoopbackProbe {
    param(
        [Parameter(Mandatory = $true)][string]$ProbeExe,
        [Parameter(Mandatory = $true)][int]$LocalPort,
        [Parameter(Mandatory = $true)][System.Net.Sockets.TcpListener]$Listener,
        [Parameter(Mandatory = $true)][string]$PhaseName
    )

    $acceptTask = $Listener.AcceptTcpClientAsync()
    & $ProbeExe "127.0.0.1" "$LocalPort"
    if ($LASTEXITCODE -ne 0) {
        throw "Loopback 127.0.0.1:$LocalPort was blocked under $PhaseName (exit $LASTEXITCODE)!"
    }
    if ($acceptTask.Wait(1000)) {
        try { $acceptTask.Result.Dispose() } catch {}
    }
}

function Test-KernelWfpLeakGuardAndReloadShield {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    $svcMoved = Join-Path $MovedDir "lark-service.exe"
    $psExe = (Get-Process -Id $PID -ErrorAction Stop).Path
    $wfpProbeDir = "C:\LarkWfpProbe"
    New-Item -ItemType Directory -Force -Path $wfpProbeDir | Out-Null
    $probeExe = Join-Path $wfpProbeDir "wfp-probe.exe"
    New-WfpProbeBinary -ProbeExe $probeExe

    $localListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $localListener.Start()
    $localPort = ([System.Net.IPEndPoint]$localListener.LocalEndpoint).Port

    try {
        & $svcMoved --install --caller-sid $Sid --caller-exe $psExe
        if ($LASTEXITCODE -ne 0) { throw "Reinstall LarkHelperService for WFP probe failed (exit $LASTEXITCODE)" }

        $escExe = $probeExe.Replace('\', '\\')

        # Phase A: ConnectedLeakGuard (blockActive=false, real KS target).
        $reqConnected = '{"op":"setKillSwitchState","blockActive":false,"targets":[{"appId":"sandbox-wfp-probe","executablePaths":["' + $escExe + '"],"packageFamilyName":null,"persistent":false}],"transientTargets":[],"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc -JsonLine $reqConnected

        $connFilters = Get-LarkKernelWfpFilters -OutXml (Join-Path $wfpProbeDir "wfp-connected.xml")
        $connStats = Assert-WfpConnectedLeakGuardFilters -ConnFilters $connFilters
        Invoke-WfpLoopbackProbe -ProbeExe $probeExe -LocalPort $localPort -Listener $localListener -PhaseName "ConnectedLeakGuard"

        # Phase B: Transient WFP reload shield (blockActive=true, targets=[], transientTargets=[wfp-probe.exe]).
        $reqTransient = '{"op":"setKillSwitchState","blockActive":true,"targets":[],"transientTargets":[{"appId":"sandbox-wfp-transient","executablePaths":["' + $escExe + '"],"packageFamilyName":null,"persistent":false}],"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc -JsonLine $reqTransient

        $trFilters = Get-LarkKernelWfpFilters -OutXml (Join-Path $wfpProbeDir "wfp-transient.xml")
        $trBlockCount = Assert-WfpTransientShieldFilters -TransientFilters $trFilters
        Invoke-WfpLoopbackProbe -ProbeExe $probeExe -LocalPort $localPort -Listener $localListener -PhaseName "transient WFP reload shield"

        $fwOut = (netsh advfirewall firewall show rule name=all 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "netsh advfirewall firewall show rule failed (exit $LASTEXITCODE): $fwOut"
        }
        if ($fwOut -match 'Lark-Managed-KS-') {
            throw "Transient WFP reload shield leaked a persistent Lark-Managed-KS-* Windows Firewall rule!"
        }

        # Phase C: Release all dynamic WFP filters.
        $reqRelease = '{"op":"setKillSwitchState","blockActive":false,"targets":[],"transientTargets":[],"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc -JsonLine $reqRelease

        $clearedFilters = Get-LarkKernelWfpFilters -OutXml (Join-Path $wfpProbeDir "wfp-cleared.xml")
        if ($clearedFilters.Count -ne 0) {
            throw "Expected 0 residual Lark WFP kernel filters after release, found $($clearedFilters.Count)"
        }

        return "ConnectedLeakGuard=$($connStats.BlockCount) blocks + $($connStats.PermitCount) loopback permits, TransientShield=$trBlockCount full blocks (0 FW rules), Cleared=0"
    } finally {
        try { $localListener.Stop() } catch {}
        Remove-Item -Recurse -Force $wfpProbeDir -ErrorAction SilentlyContinue
    }
}

function Test-UninstallFirewallAndScmCleanup {
    param([Parameter(Mandatory = $true)][string]$MovedDir)

    $svcMoved = Join-Path $MovedDir "lark-service.exe"
    netsh advfirewall firewall add rule name="Lark-Managed-KS-SandboxTest" dir=out action=block program="C:\Windows\System32\notepad.exe" enable=yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to plant test firewall rule" }

    & $svcMoved --uninstall
    if ($LASTEXITCODE -ne 0) { throw "Uninstall failed (exit $LASTEXITCODE)" }

    $svc = Get-Service -Name "LarkHelperService" -ErrorAction SilentlyContinue
    if ($null -ne $svc) { throw "LarkHelperService still in SCM after uninstall" }

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        netsh advfirewall firewall show rule name="Lark-Managed-KS-SandboxTest" 2>&1 | Out-Null
        $fwRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($fwRc -eq 0) {
        throw "Lark-Managed-KS-SandboxTest firewall rule survived --uninstall!"
    }
}

function Test-ScmTortureCycle {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    $svcMoved = Join-Path $MovedDir "lark-service.exe"
    $appMoved = Join-Path $MovedDir "lark.exe"
    for ($round = 1; $round -le 3; $round++) {
        & $svcMoved --install --caller-sid $Sid --caller-exe $appMoved
        if ($LASTEXITCODE -ne 0) { throw "Round $round install failed (exit $LASTEXITCODE)" }
        $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
        if ($svc.Status -ne "Running") { throw "Round $round service status=$($svc.Status)" }

        & $svcMoved --uninstall
        if ($LASTEXITCODE -ne 0) { throw "Round $round uninstall failed (exit $LASTEXITCODE)" }
        $gone = Get-Service -Name "LarkHelperService" -ErrorAction SilentlyContinue
        if ($null -ne $gone) { throw "Round $round service remained in SCM after uninstall" }
    }
}

function Test-FreshBootAndCliHardening {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
    $freshDir = "C:\LarkFresh"
    Copy-LarkFolder -Dest $freshDir
    $p = Start-Process -FilePath (Join-Path $freshDir "lark.exe") -WorkingDirectory $freshDir -PassThru
    Start-Sleep -Seconds 4
    $freshDump = [Win32Diag]::DumpProcessWindows($p.Id)
    $wv2Procs = @(Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue).Count
    $crashed = $p.HasExited
    Stop-AllLarkUi
    if ($crashed) { throw "lark.exe crashed on fresh empty directory boot" }
    if ($freshDump -match 'WIN: Error') {
        throw "Fresh boot popped Error dialog: $freshDump"
    }
    if ($wv2Procs -lt 1) {
        throw "Expected WebView2 renderer process to start on fresh boot (dump='$freshDump')"
    }
    foreach ($sub in @("config", "config\profiles", "runtime")) {
        $full = Join-Path $freshDir $sub
        if (-not (Test-Path $full)) { throw "Expected portable dir '$sub' to be auto-created" }
    }

    $svcMoved = Join-Path $MovedDir "lark-service.exe"
    $appMoved = Join-Path $MovedDir "lark.exe"
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $svcMoved --install --caller-sid "S-1-5-21-1)(A;;GA;;;WD" --caller-exe $appMoved 2>&1 | Out-Null
        $rc1 = $LASTEXITCODE
        & $svcMoved --test-pipe "\\.\pipe\lark-test-evil" --test-state "C:\evil.json" 2>&1 | Out-Null
        $rc2 = $LASTEXITCODE
        & $svcMoved --install --caller-sid $Sid --caller-exe $appMoved --replace-target "C:\Windows\System32\lark-service.exe" 2>&1 | Out-Null
        $rc3 = $LASTEXITCODE
        & $svcMoved --install 2>&1 | Out-Null
        $rc4 = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($rc1 -eq 0) { throw "SDDL injection SID was accepted!" }
    if ($rc2 -eq 0) { throw "Production lark-service.exe accepted --test-pipe!" }
    if ($rc3 -eq 0) { throw "Cross-directory --replace-target was accepted!" }
    if ($rc4 -eq 0) { throw "Install without --caller-sid/--caller-exe was accepted!" }

    $svc = Get-Service -Name "LarkHelperService" -ErrorAction SilentlyContinue
    if ($null -ne $svc) { throw "Rejected CLI args unexpectedly installed LarkHelperService!" }
}

function Invoke-SystemAndWfpScenarios {
    param(
        [Parameter(Mandatory = $true)][string]$MovedDir,
        [Parameter(Mandatory = $true)][string]$Sid
    )

    Invoke-SandboxCheck "17. Service restart crash-recovery cleans orphaned Lark-NRPT-Managed keys & dirty-state.json" {
        Test-ServiceCrashRecovery -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "17b. Real kernel WFP ConnectedLeakGuard & transient reload shield filters in Windows BFE" {
        Test-KernelWfpLeakGuardAndReloadShield -MovedDir $MovedDir -Sid $Sid
    }
    Invoke-SandboxCheck "18. --uninstall deletes real Windows Firewall Lark-Managed-* rules & removes SCM cleanly" {
        Test-UninstallFirewallAndScmCleanup -MovedDir $MovedDir
    }
    Invoke-SandboxCheck "19. 3x back-to-back Install -> Running -> Uninstall SCM torture cycle (0 sleep)" {
        Test-ScmTortureCycle -MovedDir $MovedDir -Sid $Sid
    }
    Invoke-SandboxCheck "20. Fresh portable boot (clean WebView2, no Error dialog) & production CLI hardening" {
        Test-FreshBootAndCliHardening -MovedDir $MovedDir -Sid $Sid
    }
}
