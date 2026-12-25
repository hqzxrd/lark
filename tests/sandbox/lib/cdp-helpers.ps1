$ErrorActionPreference = 'Stop'

# WebView2 CDP policy & evaluation helpers for Windows Sandbox E2E verification.
# Notice we do NOT set WEBVIEW2_BROWSER_EXECUTABLE_FOLDER -- lark.exe itself auto-recovers from Sandbox's stale pv.

$script:wv2PolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments"

function Enable-SandboxCdpPolicy {
    param([int]$Port = 9299)

    New-Item -Path $script:wv2PolicyKey -Force | Out-Null
    New-ItemProperty -Path $script:wv2PolicyKey -Name "lark.exe" -Value "--remote-debugging-port=$Port --remote-allow-origins=*" -PropertyType String -Force | Out-Null
}

function Disable-SandboxCdpPolicy {
    if (Test-Path $script:wv2PolicyKey) {
        Remove-ItemProperty -Path $script:wv2PolicyKey -Name "lark.exe" -ErrorAction SilentlyContinue
    }
}

function Wait-ForLarkCdpPage {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Proc,
        [int]$Port = 9299,
        [int]$TimeoutSec = 25
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ($Proc.HasExited) {
            throw "lark.exe exited prematurely (code=$($Proc.ExitCode)) while waiting for CDP"
        }
        $dump = [Win32Diag]::DumpProcessWindows($Proc.Id)
        if ($dump -match 'WIN: Error') {
            throw "lark.exe displayed Error dialog instead of WebView2 UI: $dump"
        }
        try {
            $wc = New-Object System.Net.WebClient
            $wc.Proxy = $null
            $raw = $wc.DownloadString("http://127.0.0.1:$Port/json/list")
            $wc.Dispose()
            $pages = $raw | ConvertFrom-Json
            foreach ($pg in $pages) {
                if ($pg.type -eq "page" -and $pg.webSocketDebuggerUrl -and ($pg.url -match 'tauri\.localhost|localhost')) {
                    return $pg.webSocketDebuggerUrl
                }
            }
        } catch {}
        Start-Sleep -Milliseconds 300
    }
    $finalDump = [Win32Diag]::DumpProcessWindows($Proc.Id)
    $wv2Count = @(Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue).Count
    throw "Timed out waiting for Lark WebView2 CDP page on port $Port (msedgewebview2=$wv2Count, dump='$finalDump')"
}

function Invoke-CdpEval {
    param(
        [Parameter(Mandatory = $true)][string]$WsUrl,
        [Parameter(Mandatory = $true)][string]$Js,
        [int]$TimeoutMs = 15000
    )

    $raw = [CdpClient]::EvalRaw($WsUrl, $Js, $TimeoutMs)
    $parsed = $raw | ConvertFrom-Json
    if ($parsed.result -and $parsed.result.exceptionDetails) {
        throw "JS exception in WebView2: $($parsed.result.exceptionDetails | ConvertTo-Json -Compress)"
    }
    if ($parsed.result -and $parsed.result.result) {
        return $parsed.result.result.value
    }
    return $null
}

function Wait-ForReactMounted {
    param(
        [Parameter(Mandatory = $true)][string]$WsUrl,
        [int]$TimeoutSec = 15
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $len = Invoke-CdpEval -WsUrl $WsUrl -Js "(document.getElementById('root')?.innerText || '').trim().length"
        if ([int]$len -gt 20) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "React #root never mounted content within ${TimeoutSec}s"
}

function Start-LarkWithCdp {
    param(
        [Parameter(Mandatory = $true)][string]$Dir,
        [int]$Port = 9299
    )

    Enable-SandboxCdpPolicy -Port $Port
    $wv2Data = Join-Path $Dir "wv2-data"
    New-Item -ItemType Directory -Force -Path $wv2Data | Out-Null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $Dir "lark.exe"
    $psi.WorkingDirectory = $Dir
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables["WEBVIEW2_USER_DATA_FOLDER"] = $wv2Data
    return [System.Diagnostics.Process]::Start($psi)
}

function Install-SandboxErrorProbe {
    param([Parameter(Mandatory = $true)][string]$WsUrl)

    Invoke-CdpEval -WsUrl $WsUrl -Js @"
(() => {
  window.__sandboxPageErrors = [];
  window.addEventListener('error', (e) => window.__sandboxPageErrors.push(String(e.message || e.error || 'error')));
  window.addEventListener('unhandledrejection', (e) => window.__sandboxPageErrors.push(String(e.reason || 'rejection')));
  return 'ok';
})()
"@ | Out-Null
}

function Start-RafResponsivenessProbe {
    param([Parameter(Mandatory = $true)][string]$WsUrl)

    Invoke-CdpEval -WsUrl $WsUrl -Js @"
(() => {
  window.__rafRunning = true;
  window.__rafMaxGapMs = 0;
  window.__rafFrames = 0;
  window.__sawWaitCursor = false;
  let last = performance.now();
  function tick(now) {
    if (!window.__rafRunning) return;
    const gap = now - last;
    if (gap > window.__rafMaxGapMs) window.__rafMaxGapMs = gap;
    window.__rafFrames++;
    last = now;
    const btn = document.querySelector('button[aria-label$="VPN"]');
    if (btn) {
      const c = getComputedStyle(btn).cursor;
      if (c === 'wait' || c === 'progress') window.__sawWaitCursor = true;
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
  return 'started';
})()
"@ | Out-Null
}

function Stop-RafResponsivenessProbe {
    param([Parameter(Mandatory = $true)][string]$WsUrl)

    $json = Invoke-CdpEval -WsUrl $WsUrl -Js @"
(() => {
  window.__rafRunning = false;
  return JSON.stringify({
    maxGapMs: Math.round(window.__rafMaxGapMs || 0),
    frames: window.__rafFrames || 0,
    sawWaitCursor: Boolean(window.__sawWaitCursor),
    pageErrors: window.__sandboxPageErrors || []
  });
})()
"@
    return ($json | ConvertFrom-Json)
}
