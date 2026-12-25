$ErrorActionPreference = 'Stop'

# Executed INSIDE Windows Sandbox (disposable clean Windows 11 VM with zero host impact).
# Comprehensive 22-case real-OS + live-UI correctness, responsiveness, WFP & speed suite against
# the hardened production release binaries (zero VC++ DLLs, zero test-hooks, real SYSTEM service,
# real WebView2, real mihomo.exe, real Windows Registry, real WFP BFE & Windows Defender Firewall):
#
#   1. Install LarkHelperService from Cyrillic + spaces path (`C:\Lark Тест\Моя Папка`)
#   2. Real `mihomo.exe -t` validation from Cyrillic + spaces path with bundled GeoDBs
#   3. Named Pipe rejects unauthorized caller (all 10) & survives slowloris DoS
#   4. Portable folder relocation (`SERVICE_CALLER_MISMATCH`) no deadlock + seamless live reinstall
#   5. 5x simultaneous `lark.exe` launch storm leaves exactly 1 surviving instance
#   6. Protected `C:\Program Files\` launch boots WebView2 cleanly & surfaces PORTABLE_NOT_WRITABLE
#   7. Corrupt `settings.json` + corrupt profile JSON alongside UTF-8 BOM `ValidNode` boots & keeps `ValidNode`
#   8. Live-UI Connect + real SYSTEM service + auto-clear poisoned HKCU System Proxy + zero UI freeze / zero cursor-wait
#   9. Real packet routing correctness: encrypted DNS, RU -> Direct bypass, foreign -> VPN, custom Direct/Block, live UI RU hot-reload (same PID)
#  10. Real speed & SHA-256 integrity benchmark: 32 MB HTTP Download + 8 MB SOCKS5 Upload + live Dashboard MB UI
#  11. 24x concurrent parallel streams stress test (24 MB parallel) + SHA-256 + mihomo memory leak guard
#  12. In-UI live server hot-switch (NodeA -> NodeB, same PID) + Disconnect -> Reconnect -> Disconnect + zero cursor-wait & zero freeze
#  13. In-UI navigation across all 6 tabs + live rule hot-reload CRUD (same PID) + human-readable Russian error check
#  14. Watchdog detects forcible `mihomo.exe` kill -> transitions to `error` -> 1-click reconnect -> clean disconnect
#  15. Pre-flight port conflict (`127.0.0.1:10808` occupied) -> clear Russian error + 0 zombie mihomo
#  16. Missing `bin\mihomo.exe` -> clear Russian error without crashing UI
# 16b. Audit `runtime\mihomo.log` (0 `level=error` / `level=fatal` / `listen err:` / DNS bind errors)
#  17. Service restart crash-recovery cleans orphaned `Lark-NRPT-Managed` keys & `dirty-state.json`
# 17b. Real kernel WFP `ConnectedLeakGuard` (LAN/private/DNS53 blocks + loopback permit) & transient reload shield in Windows BFE
#  18. `--uninstall` deletes real Windows Defender Firewall `Lark-Managed-*` rules & removes SCM cleanly
#  19. 3x consecutive back-to-back Install -> Running -> Uninstall SCM torture loop (0 sleep)
#  20. Fresh portable folder auto-bootstraps dirs & clean WebView2 + production CLI hardening (SDDL / --test-pipe)

$larkDir = "C:\LarkTest\bin"
$reportDir = "C:\LarkTest\results"
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
$reportPath = Join-Path $reportDir "sandbox-report.json"
$logPath = Join-Path $reportDir "sandbox-console.log"
Start-Transcript -Path $logPath -Force | Out-Null

$results = [System.Collections.Generic.List[object]]::new()

function Run-Check($Name, [scriptblock]$Action) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $note = & $Action
        $sw.Stop()
        $noteStr = if ($note -is [string] -and $note.Trim().Length -gt 0) { $note.Trim() } else { $null }
        $results.Add([pscustomobject]@{ name = $Name; status = "PASS"; ms = $sw.ElapsedMilliseconds; note = $noteStr; error = $null })
        if ($noteStr) {
            Write-Host "[PASS] $Name ($($sw.ElapsedMilliseconds)ms) -- $noteStr" -ForegroundColor Green
        } else {
            Write-Host "[PASS] $Name ($($sw.ElapsedMilliseconds)ms)" -ForegroundColor Green
        }
    } catch {
        $sw.Stop()
        $results.Add([pscustomobject]@{ name = $Name; status = "FAIL"; ms = $sw.ElapsedMilliseconds; note = $null; error = $_.Exception.Message })
        Write-Host "[FAIL] $Name : $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Copy-LarkFolder($Dest) {
    if (Test-Path $Dest) { Remove-Item -Recurse -Force $Dest }
    Copy-Item -Recurse -Force $larkDir $Dest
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

Add-Type -ReferencedAssemblies @("System.dll", "System.Core.dll") -TypeDefinition @"
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;

public static class Win32Diag {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hWndParent, EnumProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    public static string DumpProcessWindows(int pid) {
        var lines = new List<string>();
        EnumWindows((h, _) => {
            uint wpid = 0;
            GetWindowThreadProcessId(h, out wpid);
            if (wpid == (uint)pid) {
                var sb = new StringBuilder(512);
                GetWindowText(h, sb, sb.Capacity);
                var title = sb.ToString();
                if (!string.IsNullOrEmpty(title)) {
                    lines.Add("WIN: " + title);
                    EnumChildWindows(h, (ch, __) => {
                        var csb = new StringBuilder(1024);
                        GetWindowText(ch, csb, csb.Capacity);
                        var ct = csb.ToString();
                        if (!string.IsNullOrEmpty(ct)) lines.Add("  CHILD: " + ct);
                        return true;
                    }, IntPtr.Zero);
                }
            }
            return true;
        }, IntPtr.Zero);
        return string.Join(" | ", lines);
    }
}

public static class CdpClient {
    private static string JsonEscape(string s) {
        var sb = new StringBuilder(s.Length + 16);
        foreach (char c in s) {
            switch (c) {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                    else sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    public static string EvalRaw(string wsUrl, string jsExpr, int timeoutMs) {
        using (var ws = new ClientWebSocket())
        using (var cts = new CancellationTokenSource(timeoutMs)) {
            ws.ConnectAsync(new Uri(wsUrl), cts.Token).GetAwaiter().GetResult();
            string payload = "{\"id\":1,\"method\":\"Runtime.evaluate\",\"params\":{\"expression\":\"" +
                             JsonEscape(jsExpr) +
                             "\",\"awaitPromise\":true,\"returnByValue\":true}}";
            byte[] sendBytes = Encoding.UTF8.GetBytes(payload);
            ws.SendAsync(new ArraySegment<byte>(sendBytes), WebSocketMessageType.Text, true, cts.Token).GetAwaiter().GetResult();

            var recvBuf = new byte[16384];
            while (true) {
                using (var ms = new MemoryStream()) {
                    WebSocketReceiveResult res;
                    do {
                        res = ws.ReceiveAsync(new ArraySegment<byte>(recvBuf), cts.Token).GetAwaiter().GetResult();
                        if (res.MessageType == WebSocketMessageType.Close) {
                            throw new Exception("CDP WebSocket closed before response");
                        }
                        ms.Write(recvBuf, 0, res.Count);
                    } while (!res.EndOfMessage);

                    string text = Encoding.UTF8.GetString(ms.ToArray());
                    if (text.Contains("\"id\":1")) {
                        try {
                            ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "ok", CancellationToken.None).Wait(250);
                        } catch {}
                        return text;
                    }
                }
            }
        }
    }
}

public class BenchResult {
    public long Bytes;
    public long ElapsedMs;
    public double MegaBytesPerSec;
    public double MegabitsPerSec;
    public bool Sha256Match;
    public int HttpStatus;
    public string Error;
}

public class ConcurrentBenchResult {
    public int Workers;
    public int Succeeded;
    public int Failed;
    public long TotalBytes;
    public long ElapsedMs;
    public double AggregateMBps;
    public string FirstError;
}

public class SandboxTrafficBench : IDisposable {
    private static readonly byte[] Chunk64K = BuildChunk64K();
    private TcpListener _socksListener;
    private TcpListener _httpListener;
    private volatile bool _running;
    private int _httpPort;
    private long _proxiedConnections;
    private long _proxiedBytes;
    private long _httpHits;
    private ConcurrentBag<string> _targets = new ConcurrentBag<string>();
    private ConcurrentBag<string> _httpHosts = new ConcurrentBag<string>();

    private static byte[] BuildChunk64K() {
        var b = new byte[65536];
        for (int i = 0; i < b.Length; i++) {
            b[i] = (byte)((i * 31 + 17) & 0xFF);
        }
        return b;
    }

    public static string ExpectedPatternSha256(int megabytes) {
        long total = (long)megabytes * 1024L * 1024L;
        using (var sha = SHA256.Create()) {
            long rem = total;
            while (rem > 0) {
                int step = (int)Math.Min(rem, Chunk64K.Length);
                sha.TransformBlock(Chunk64K, 0, step, null, 0);
                rem -= step;
            }
            sha.TransformFinalBlock(new byte[0], 0, 0);
            return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
        }
    }

    public long ProxiedConnections { get { return Interlocked.Read(ref _proxiedConnections); } }
    public long ProxiedBytes { get { return Interlocked.Read(ref _proxiedBytes); } }
    public long HttpHits { get { return Interlocked.Read(ref _httpHits); } }

    public bool SawUpstreamTarget(string host) {
        foreach (var t in _targets) {
            if (string.Equals(t, host, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public void ResetCounters() {
        Interlocked.Exchange(ref _proxiedConnections, 0);
        Interlocked.Exchange(ref _proxiedBytes, 0);
        Interlocked.Exchange(ref _httpHits, 0);
        _targets = new ConcurrentBag<string>();
        _httpHosts = new ConcurrentBag<string>();
    }

    public void Start(int socksPort, int httpPort) {
        int workerMin, ioMin;
        ThreadPool.GetMinThreads(out workerMin, out ioMin);
        ThreadPool.SetMinThreads(Math.Max(workerMin, 256), Math.Max(ioMin, 256));
        _httpPort = httpPort;
        _running = true;
        _httpListener = new TcpListener(IPAddress.Loopback, httpPort);
        _httpListener.Start(128);
        _socksListener = new TcpListener(IPAddress.Loopback, socksPort);
        _socksListener.Start(128);

        Task.Run(() => AcceptHttpLoop());
        Task.Run(() => AcceptSocksLoop());
    }

    private void AcceptHttpLoop() {
        while (_running) {
            try {
                var client = _httpListener.AcceptTcpClient();
                Task.Run(() => HandleHttpClient(client));
            } catch {
                if (!_running) break;
            }
        }
    }

    private void AcceptSocksLoop() {
        while (_running) {
            try {
                var client = _socksListener.AcceptTcpClient();
                Task.Run(() => HandleSocksClient(client));
            } catch {
                if (!_running) break;
            }
        }
    }

    private static int ReadExact(NetworkStream s, byte[] buf, int offset, int count) {
        int total = 0;
        while (total < count) {
            int n = s.Read(buf, offset + total, count - total);
            if (n <= 0) return total;
            total += n;
        }
        return total;
    }

    private static string ReadHeaders(NetworkStream s, out byte[] leftover) {
        var ms = new MemoryStream();
        var buf = new byte[4096];
        leftover = new byte[0];
        while (ms.Length < 65536) {
            int n = s.Read(buf, 0, buf.Length);
            if (n <= 0) break;
            ms.Write(buf, 0, n);
            var arr = ms.ToArray();
            int idx = FindHeaderEnd(arr);
            if (idx >= 0) {
                int bodyStart = idx + 4;
                if (bodyStart < arr.Length) {
                    leftover = new byte[arr.Length - bodyStart];
                    Buffer.BlockCopy(arr, bodyStart, leftover, 0, leftover.Length);
                }
                return Encoding.ASCII.GetString(arr, 0, idx);
            }
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    private static int FindHeaderEnd(byte[] arr) {
        for (int i = 0; i <= arr.Length - 4; i++) {
            if (arr[i] == 13 && arr[i + 1] == 10 && arr[i + 2] == 13 && arr[i + 3] == 10) {
                return i;
            }
        }
        return -1;
    }

    private void HandleHttpClient(TcpClient client) {
        using (client) {
            try {
                client.NoDelay = true;
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                using (var ns = client.GetStream()) {
                    byte[] leftover;
                    string headerBlock = ReadHeaders(ns, out leftover);
                    if (string.IsNullOrEmpty(headerBlock)) return;

                    var lines = headerBlock.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) return;
                    var reqParts = lines[0].Split(' ');
                    if (reqParts.Length < 2) return;
                    string method = reqParts[0];
                    string path = reqParts[1];
                    long contentLength = 0;
                    string hostHdr = "";
                    for (int i = 1; i < lines.Length; i++) {
                        int colon = lines[i].IndexOf(':');
                        if (colon > 0) {
                            string k = lines[i].Substring(0, colon).Trim();
                            string v = lines[i].Substring(colon + 1).Trim();
                            if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) {
                                long.TryParse(v, out contentLength);
                            } else if (k.Equals("Host", StringComparison.OrdinalIgnoreCase)) {
                                hostHdr = v;
                            }
                        }
                    }

                    Interlocked.Increment(ref _httpHits);
                    if (!string.IsNullOrEmpty(hostHdr)) _httpHosts.Add(hostHdr);

                    if (path.StartsWith("/generate_204")) {
                        byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        ns.Write(resp, 0, resp.Length);
                        return;
                    }

                    if (path.StartsWith("/blob/")) {
                        int mb = 1;
                        int.TryParse(path.Substring(6), out mb);
                        if (mb < 1) mb = 1;
                        long totalBytes = (long)mb * 1024L * 1024L;
                        byte[] hdr = Encoding.ASCII.GetBytes(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                            totalBytes + "\r\nConnection: close\r\n\r\n");
                        ns.Write(hdr, 0, hdr.Length);
                        long rem = totalBytes;
                        while (rem > 0) {
                            int step = (int)Math.Min(rem, Chunk64K.Length);
                            ns.Write(Chunk64K, 0, step);
                            rem -= step;
                        }
                        return;
                    }

                    if (method.Equals("POST", StringComparison.OrdinalIgnoreCase) && path.StartsWith("/upload")) {
                        using (var sha = SHA256.Create()) {
                            long readTotal = 0;
                            if (leftover.Length > 0) {
                                int take = (int)Math.Min(leftover.Length, contentLength);
                                sha.TransformBlock(leftover, 0, take, null, 0);
                                readTotal += take;
                            }
                            var rbuf = new byte[65536];
                            while (readTotal < contentLength) {
                                int toRead = (int)Math.Min(rbuf.Length, contentLength - readTotal);
                                int n = ns.Read(rbuf, 0, toRead);
                                if (n <= 0) break;
                                sha.TransformBlock(rbuf, 0, n, null, 0);
                                readTotal += n;
                            }
                            sha.TransformFinalBlock(new byte[0], 0, 0);
                            string hex = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                            string body = "{\"bytes\":" + readTotal + ",\"sha256\":\"" + hex + "\"}";
                            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
                            byte[] hdr = Encoding.ASCII.GetBytes(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                                bodyBytes.Length + "\r\nConnection: close\r\n\r\n");
                            ns.Write(hdr, 0, hdr.Length);
                            ns.Write(bodyBytes, 0, bodyBytes.Length);
                        }
                        return;
                    }

                    byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                    ns.Write(okResp, 0, okResp.Length);
                }
            } catch {}
        }
    }

    private void HandleSocksClient(TcpClient client) {
        using (client) {
            try {
                client.NoDelay = true;
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                using (var cs = client.GetStream()) {
                    var head = new byte[2];
                    if (ReadExact(cs, head, 0, 2) < 2 || head[0] != 5) return;
                    var methods = new byte[head[1]];
                    if (ReadExact(cs, methods, 0, methods.Length) < methods.Length) return;
                    cs.Write(new byte[] { 5, 0 }, 0, 2);

                    var req = new byte[4];
                    if (ReadExact(cs, req, 0, 4) < 4 || req[0] != 5 || req[1] != 1) return;
                    string targetHost = "";
                    byte atyp = req[3];
                    if (atyp == 1) {
                        var ipb = new byte[4];
                        if (ReadExact(cs, ipb, 0, 4) < 4) return;
                        targetHost = new IPAddress(ipb).ToString();
                    } else if (atyp == 3) {
                        var lenb = new byte[1];
                        if (ReadExact(cs, lenb, 0, 1) < 1) return;
                        var domb = new byte[lenb[0]];
                        if (ReadExact(cs, domb, 0, domb.Length) < domb.Length) return;
                        targetHost = Encoding.ASCII.GetString(domb);
                    } else if (atyp == 4) {
                        var ip6 = new byte[16];
                        if (ReadExact(cs, ip6, 0, 16) < 16) return;
                        targetHost = new IPAddress(ip6).ToString();
                    } else {
                        return;
                    }
                    var portb = new byte[2];
                    if (ReadExact(cs, portb, 0, 2) < 2) return;
                    int targetPort = (portb[0] << 8) | portb[1];

                    // Reject external/unrelated destinations (e.g. background auto-ping to gstatic:443
                    // inside offline Windows Sandbox) so they never pollute local HTTP mock counters.
                    if (targetPort != _httpPort) {
                        cs.Write(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    _targets.Add(targetHost);
                    Interlocked.Increment(ref _proxiedConnections);

                    using (var upstream = new TcpClient()) {
                        upstream.NoDelay = true;
                        upstream.Connect(IPAddress.Loopback, _httpPort);
                        cs.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, 0, 10);

                        using (var us = upstream.GetStream()) {
                            var t1 = Task.Run(() => Relay(cs, us));
                            Relay(us, cs);
                            try { client.Client.Shutdown(SocketShutdown.Send); } catch {}
                            try { t1.Wait(2000); } catch {}
                        }
                    }
                }
            } catch {}
        }
    }

    private void Relay(NetworkStream src, NetworkStream dst) {
        var buf = new byte[65536];
        try {
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0) {
                dst.Write(buf, 0, n);
                Interlocked.Add(ref _proxiedBytes, n);
            }
        } catch {}
    }

    public static int ProbeHttp204ViaProxy(string proxyHost, int proxyPort, string targetHost, int targetPort) {
        try {
            using (var tcp = new TcpClient()) {
                tcp.ReceiveTimeout = 6000;
                tcp.SendTimeout = 6000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    string req = "GET http://" + targetHost + ":" + targetPort + "/generate_204 HTTP/1.1\r\n" +
                                 "Host: " + targetHost + ":" + targetPort + "\r\nConnection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    ns.Write(reqBytes, 0, reqBytes.Length);
                    byte[] leftover;
                    string hdr = ReadHeaders(ns, out leftover);
                    if (string.IsNullOrEmpty(hdr)) return 0;
                    var firstLine = hdr.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
                    var parts = firstLine.Split(' ');
                    int code = 0;
                    if (parts.Length >= 2) int.TryParse(parts[1], out code);
                    return code;
                }
            }
        } catch {
            return 0;
        }
    }

    public static BenchResult DownloadViaHttpProxy(string proxyHost, int proxyPort, string targetHost, int targetPort, int megabytes) {
        var res = new BenchResult();
        var sw = Stopwatch.StartNew();
        try {
            long expectedBytes = (long)megabytes * 1024L * 1024L;
            string expectedHash = ExpectedPatternSha256(megabytes);

            using (var tcp = new TcpClient()) {
                tcp.NoDelay = true;
                tcp.ReceiveTimeout = 30000;
                tcp.SendTimeout = 30000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    string req = "GET http://" + targetHost + ":" + targetPort + "/blob/" + megabytes + " HTTP/1.1\r\n" +
                                 "Host: " + targetHost + ":" + targetPort + "\r\nConnection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    ns.Write(reqBytes, 0, reqBytes.Length);

                    byte[] leftover;
                    string hdr = ReadHeaders(ns, out leftover);
                    var firstLine = hdr.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
                    var parts = firstLine.Split(' ');
                    int status = 0;
                    if (parts.Length >= 2) int.TryParse(parts[1], out status);
                    res.HttpStatus = status;
                    if (status != 200) {
                        res.Error = "Unexpected HTTP status: " + firstLine;
                        return res;
                    }

                    using (var sha = SHA256.Create()) {
                        long total = 0;
                        if (leftover.Length > 0) {
                            sha.TransformBlock(leftover, 0, leftover.Length, null, 0);
                            total += leftover.Length;
                        }
                        var buf = new byte[65536];
                        int n;
                        while ((n = ns.Read(buf, 0, buf.Length)) > 0) {
                            sha.TransformBlock(buf, 0, n, null, 0);
                            total += n;
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        sw.Stop();
                        string actualHash = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                        res.Bytes = total;
                        res.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
                        res.MegaBytesPerSec = (total / (1024.0 * 1024.0)) / (res.ElapsedMs / 1000.0);
                        res.MegabitsPerSec = res.MegaBytesPerSec * 8.0;
                        res.Sha256Match = (total == expectedBytes) && string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase);
                        if (!res.Sha256Match) {
                            res.Error = "Integrity mismatch: bytes=" + total + "/" + expectedBytes + ", sha=" + actualHash;
                        }
                    }
                }
            }
        } catch (Exception ex) {
            sw.Stop();
            res.ElapsedMs = sw.ElapsedMilliseconds;
            res.Error = ex.Message;
        }
        return res;
    }

    public static BenchResult UploadViaSocks5Proxy(string proxyHost, int proxyPort, string targetHost, int targetPort, int megabytes) {
        var res = new BenchResult();
        var sw = Stopwatch.StartNew();
        try {
            long totalBytes = (long)megabytes * 1024L * 1024L;
            string expectedHash = ExpectedPatternSha256(megabytes);

            using (var tcp = new TcpClient()) {
                tcp.NoDelay = true;
                tcp.ReceiveTimeout = 30000;
                tcp.SendTimeout = 30000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    // SOCKS5 greeting
                    ns.Write(new byte[] { 5, 1, 0 }, 0, 3);
                    var g = new byte[2];
                    if (ReadExact(ns, g, 0, 2) < 2 || g[0] != 5 || g[1] != 0) {
                        res.Error = "SOCKS5 greeting failed";
                        return res;
                    }
                    // SOCKS5 CONNECT domain
                    byte[] domBytes = Encoding.ASCII.GetBytes(targetHost);
                    var creq = new byte[4 + 1 + domBytes.Length + 2];
                    creq[0] = 5; creq[1] = 1; creq[2] = 0; creq[3] = 3;
                    creq[4] = (byte)domBytes.Length;
                    Buffer.BlockCopy(domBytes, 0, creq, 5, domBytes.Length);
                    creq[5 + domBytes.Length] = (byte)((targetPort >> 8) & 0xFF);
                    creq[6 + domBytes.Length] = (byte)(targetPort & 0xFF);
                    ns.Write(creq, 0, creq.Length);

                    var cresp = new byte[4];
                    if (ReadExact(ns, cresp, 0, 4) < 4 || cresp[1] != 0) {
                        res.Error = "SOCKS5 CONNECT rejected (rep=" + cresp[1] + ")";
                        return res;
                    }
                    int addrSkip = cresp[3] == 1 ? 4 : (cresp[3] == 4 ? 16 : 0);
                    if (cresp[3] == 3) {
                        var lb = new byte[1];
                        ReadExact(ns, lb, 0, 1);
                        addrSkip = lb[0];
                    }
                    var tail = new byte[addrSkip + 2];
                    ReadExact(ns, tail, 0, tail.Length);

                    string hdr = "POST /upload HTTP/1.1\r\nHost: " + targetHost + ":" + targetPort +
                                 "\r\nContent-Length: " + totalBytes + "\r\nConnection: close\r\n\r\n";
                    byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                    ns.Write(hdrBytes, 0, hdrBytes.Length);

                    long rem = totalBytes;
                    while (rem > 0) {
                        int step = (int)Math.Min(rem, Chunk64K.Length);
                        ns.Write(Chunk64K, 0, step);
                        rem -= step;
                    }

                    byte[] leftover;
                    string respHdr = ReadHeaders(ns, out leftover);
                    var firstLine = respHdr.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
                    var parts = firstLine.Split(' ');
                    int status = 0;
                    if (parts.Length >= 2) int.TryParse(parts[1], out status);
                    res.HttpStatus = status;

                    var bodyMs = new MemoryStream();
                    if (leftover.Length > 0) bodyMs.Write(leftover, 0, leftover.Length);
                    var rbuf = new byte[4096];
                    int rn;
                    while ((rn = ns.Read(rbuf, 0, rbuf.Length)) > 0) {
                        bodyMs.Write(rbuf, 0, rn);
                    }
                    sw.Stop();

                    string bodyText = Encoding.UTF8.GetString(bodyMs.ToArray());
                    res.Bytes = totalBytes;
                    res.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
                    res.MegaBytesPerSec = (totalBytes / (1024.0 * 1024.0)) / (res.ElapsedMs / 1000.0);
                    res.MegabitsPerSec = res.MegaBytesPerSec * 8.0;
                    res.Sha256Match = (status == 200) && bodyText.Contains(expectedHash) && bodyText.Contains("\"bytes\":" + totalBytes);
                    if (!res.Sha256Match) {
                        res.Error = "Upload mismatch (status=" + status + ", body=" + bodyText + ")";
                    }
                }
            }
        } catch (Exception ex) {
            sw.Stop();
            res.ElapsedMs = sw.ElapsedMilliseconds;
            res.Error = ex.Message;
        }
        return res;
    }

    public static ConcurrentBenchResult RunConcurrentDownloads(string proxyHost, int proxyPort, string targetHost, int targetPort, int workers, int mbPerWorker) {
        var agg = new ConcurrentBenchResult();
        agg.Workers = workers;
        var sw = Stopwatch.StartNew();
        var tasks = new Task<BenchResult>[workers];
        for (int i = 0; i < workers; i++) {
            tasks[i] = Task.Run(() => DownloadViaHttpProxy(proxyHost, proxyPort, targetHost, targetPort, mbPerWorker));
        }
        Task.WaitAll(tasks);
        sw.Stop();

        agg.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
        foreach (var t in tasks) {
            var r = t.Result;
            if (r.Sha256Match) {
                agg.Succeeded++;
                agg.TotalBytes += r.Bytes;
            } else {
                agg.Failed++;
                if (string.IsNullOrEmpty(agg.FirstError)) agg.FirstError = r.Error;
            }
        }
        agg.AggregateMBps = (agg.TotalBytes / (1024.0 * 1024.0)) / (agg.ElapsedMs / 1000.0);
        return agg;
    }

    public void Dispose() {
        _running = false;
        try { if (_socksListener != null) _socksListener.Stop(); } catch {}
        try { if (_httpListener != null) _httpListener.Stop(); } catch {}
    }
}
"@

# Enable HKLM WebView2 policy for elevated Sandbox CDP testing (WebView2 150+ ignores user env vars when elevated).
# Notice we do NOT set WEBVIEW2_BROWSER_EXECUTABLE_FOLDER — lark.exe itself auto-recovers from Sandbox's stale pv!
$wv2PolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments"
function Enable-SandboxCdpPolicy([int]$Port = 9299) {
    New-Item -Path $wv2PolicyKey -Force | Out-Null
    New-ItemProperty -Path $wv2PolicyKey -Name "lark.exe" -Value "--remote-debugging-port=$Port --remote-allow-origins=*" -PropertyType String -Force | Out-Null
}
function Disable-SandboxCdpPolicy {
    if (Test-Path $wv2PolicyKey) {
        Remove-ItemProperty -Path $wv2PolicyKey -Name "lark.exe" -ErrorAction SilentlyContinue
    }
}

function Wait-ForLarkCdpPage([System.Diagnostics.Process]$Proc, [int]$Port = 9299, [int]$TimeoutSec = 25) {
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

function Invoke-CdpEval([string]$WsUrl, [string]$Js, [int]$TimeoutMs = 15000) {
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

function Wait-ForReactMounted([string]$WsUrl, [int]$TimeoutSec = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $len = Invoke-CdpEval $WsUrl "(document.getElementById('root')?.innerText || '').trim().length"
        if ([int]$len -gt 20) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "React #root never mounted content within ${TimeoutSec}s"
}

function Start-LarkWithCdp([string]$Dir, [int]$Port = 9299) {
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

function Install-SandboxErrorProbe([string]$WsUrl) {
    Invoke-CdpEval $WsUrl @"
(() => {
  window.__sandboxPageErrors = [];
  window.addEventListener('error', (e) => window.__sandboxPageErrors.push(String(e.message || e.error || 'error')));
  window.addEventListener('unhandledrejection', (e) => window.__sandboxPageErrors.push(String(e.reason || 'rejection')));
  return 'ok';
})()
"@ | Out-Null
}

function Start-RafResponsivenessProbe([string]$WsUrl) {
    Invoke-CdpEval $WsUrl @"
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

function Stop-RafResponsivenessProbe([string]$WsUrl) {
    $json = Invoke-CdpEval $WsUrl @"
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

# Build exact UTF-16 Cyrillic + spaces path (`C:\Lark Тест\Моя Папка`) safely in PowerShell 5.1
$cyrillicDir = "C:\Lark " + ([char]0x0422) + ([char]0x0435) + ([char]0x0441) + ([char]0x0442) + "\" +
               ([char]0x041C) + ([char]0x043E) + ([char]0x044F) + " " +
               ([char]0x041F) + ([char]0x0430) + ([char]0x043F) + ([char]0x043A) + ([char]0x0430)
$movedDir = "C:\LarkMoved"
$protectedDir = "C:\Program Files\LarkProtectedTest"

Copy-LarkFolder $cyrillicDir
$svcCyr = Join-Path $cyrillicDir "lark-service.exe"
$appCyr = Join-Path $cyrillicDir "lark.exe"
$sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value

# 1. Install from Cyrillic + spaces path
Run-Check "1. Install LarkHelperService from Cyrillic + spaces path" {
    & $svcCyr --install --caller-sid $sid --caller-exe $appCyr
    if ($LASTEXITCODE -ne 0) { throw "Exit code $LASTEXITCODE" }
    $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc.Status -ne "Running") { throw "Service status is $($svc.Status), expected Running" }
    $regExe = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Lark\Helper" -Name "AllowedCallerExe" -ErrorAction Stop).AllowedCallerExe
    if ($regExe -ne $appCyr) { throw "HKLM AllowedCallerExe mismatch: got '$regExe', expected '$appCyr'" }
}

# 2. Real mihomo.exe -t from Cyrillic + spaces directory
Run-Check "2. Real mihomo.exe -t config validation from Cyrillic + spaces path" {
    $mihomo = Join-Path $cyrillicDir "bin\mihomo.exe"
    if (-not (Test-Path $mihomo)) { throw "mihomo.exe missing at $mihomo" }
    $binDir = Join-Path $cyrillicDir "bin"
    $yamlPath = Join-Path $cyrillicDir "test-cyrillic.yaml"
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

# 3. Evil same-SID Named Pipe slowloris + 10x spam DoS resilience
Run-Check "3. Named Pipe rejects unauthorized caller (all 10) & survives slowloris DoS" {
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
                    if ($null -eq $resp) { $rejected = $true }
                    else {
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

# 4. Portable folder relocation (SERVICE_CALLER_MISMATCH) deadlock immunity + live upgrade
Run-Check "4. Portable relocation (SERVICE_CALLER_MISMATCH) no deadlock + seamless reinstall" {
    Copy-LarkFolder $movedDir
    $appMoved = Join-Path $movedDir "lark.exe"
    $svcMoved = Join-Path $movedDir "lark-service.exe"

    Disable-SandboxCdpPolicy
    $p = Start-Process -FilePath $appMoved -WorkingDirectory $movedDir -PassThru
    Start-Sleep -Seconds 3
    $dump = [Win32Diag]::DumpProcessWindows($p.Id)
    $crashed = $p.HasExited
    Stop-AllLarkUi
    if ($crashed) { throw "Relocated lark.exe crashed on SERVICE_CALLER_MISMATCH" }
    if ($dump -match 'WIN: Error') { throw "Relocated lark.exe popped Error dialog: $dump" }

    & $svcMoved --install --caller-sid $sid --caller-exe $appMoved
    if ($LASTEXITCODE -ne 0) { throw "Live reinstall to moved path failed (exit $LASTEXITCODE)" }
    $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc.Status -ne "Running") { throw "Upgraded service status is $($svc.Status)" }
    $regExe = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Lark\Helper" -Name "AllowedCallerExe" -ErrorAction Stop).AllowedCallerExe
    if ($regExe -ne $appMoved) { throw "HKLM AllowedCallerExe did not update to '$appMoved' (got '$regExe')" }

    # Also test 1-click staged `lark-service.new.exe --replace-target` live hot-swap while LarkHelperService is Running!
    $stagedMoved = Join-Path $movedDir "lark-service.new.exe"
    Copy-Item -Force $svcMoved $stagedMoved
    & $stagedMoved --install --caller-sid $sid --caller-exe $appMoved --replace-target $svcMoved
    if ($LASTEXITCODE -ne 0) { throw "1-click staged --replace-target update failed (exit $LASTEXITCODE)" }
    Remove-Item -Force $stagedMoved -ErrorAction SilentlyContinue
    $svc2 = Get-Service -Name "LarkHelperService" -ErrorAction Stop
    if ($svc2.Status -ne "Running") { throw "Service status after --replace-target is $($svc2.Status)" }
    $scmBin = (Get-CimInstance Win32_Service -Filter "Name='LarkHelperService'").PathName
    if ($scmBin -match 'lark-service\.new\.exe') {
        throw "SCM PathName still points to lark-service.new.exe instead of lark-service.exe: $scmBin"
    }
}

# 5. 5x simultaneous lark.exe launch storm (single-instance race)
Run-Check "5. 5x simultaneous lark.exe launch storm leaves exactly 1 instance" {
    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
    $appMoved = Join-Path $movedDir "lark.exe"
    $procs = @()
    for ($i = 0; $i -lt 5; $i++) {
        $procs += Start-Process -FilePath $appMoved -WorkingDirectory $movedDir -PassThru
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

# 6. Protected UAC folder (C:\Program Files\...) boots WebView2 cleanly & reports PORTABLE_NOT_WRITABLE
Run-Check "6. Protected C:\Program Files\ launch boots WebView2 & reports PORTABLE_NOT_WRITABLE" {
    Stop-AllLarkUi
    Copy-LarkFolder $protectedDir
    try {
        $p = Start-LarkWithCdp -Dir $protectedDir -Port 9299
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
        Remove-Item -Recurse -Force $protectedDir -ErrorAction SilentlyContinue
    }
}

# 7. Corrupt settings.json + corrupt profile JSON alongside UTF-8 BOM ValidNode -> WebView2 boots & keeps ValidNode
Run-Check "7. Corrupt settings.json & malformed profile JSON graceful boot + preserves UTF-8 BOM ValidNode" {
    Stop-AllLarkUi
    $corruptDir = "C:\LarkCorrupt"
    Copy-LarkFolder $corruptDir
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

# Prepare live integration session in $movedDir (authorized for SYSTEM LarkHelperService)
# Plant two profiles (SandboxNodeA + SandboxNodeB), network rules (direct + block),
# and a Sandbox hosts entry for the custom DIRECT domain (`sandbox-direct.lark.test`)
# so DIRECT `hosts` resolution returns HTTP 204 inside the offline Windows Sandbox VM,
# while `sandbox-test.ru` remains an external `.ru` domain (NOT mapped to 127.0.0.1 in hosts,
# otherwise `mihomo` with `dns.enable: true` + `use-system-hosts: true` legitimately routes
# 127.0.0.1 DIRECT via `GEOIP,private`) and flips cleanly into SOCKS5 upstream when RU->Direct is OFF!
$hostsFile = "$env:WINDIR\System32\drivers\etc\hosts"
Add-Content -Path $hostsFile -Value "`r`n127.0.0.1 sandbox-direct.lark.test`r`n"

$movedCfgDir = Join-Path $movedDir "config"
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

$bench = New-Object SandboxTrafficBench
$bench.Start(19999, 19998)

$script:liveProc = $null
$script:liveWs = $null

try {
    # 8. Live-UI Connect over real SYSTEM service + auto-clear poisoned HKCU System Proxy + zero freeze / zero wait-cursor
    Run-Check "8. Live-UI Connect + SYSTEM service + auto-clear System Proxy + zero UI freeze / zero wait-cursor" {
        Stop-AllLarkUi
        $inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $inetKey -Name "ProxyServer" -Value "127.0.0.1:10808" -Type String -Force

        $script:liveProc = Start-LarkWithCdp -Dir $movedDir -Port 9299
        $script:liveWs = Wait-ForLarkCdpPage -Proc $script:liveProc -Port 9299 -TimeoutSec 25
        Wait-ForReactMounted -WsUrl $script:liveWs -TimeoutSec 15
        Install-SandboxErrorProbe -WsUrl $script:liveWs

        # Verify real SYSTEM LarkHelperService Named Pipe handshake succeeded
        $svcJson = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_service_status').then(s => JSON.stringify(s))"
        $svcSt = $svcJson | ConvertFrom-Json
        if (-not $svcSt.installed -or -not $svcSt.running -or -not $svcSt.pipeConnected) {
            throw "Expected live SYSTEM service pipeConnected=true, got: $svcJson"
        }

        # Start RAF freeze + cursor-wait monitor BEFORE clicking Connect
        Start-RafResponsivenessProbe -WsUrl $script:liveWs
        $clicked = Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (!b) return 'missing'; b.click(); return b.getAttribute('aria-label'); })()"
        if ($clicked -eq "missing") { throw "Power VPN button not found in DOM" }

        # Immediately interact with sidebar tabs WHILE connecting to verify UI never blocks!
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
        "frames=$($raf.frames), maxGap=$($raf.maxGapMs)ms, waitCursor=false, ProxyEnable=0"
    }

    # 9. Real packet routing correctness: RU -> Direct bypasses VPN, foreign -> VPN, custom Direct/Block, live RU UI toggle
    Run-Check "9. Real routing correctness: RU->Direct bypass, foreign->VPN, custom Direct/Block & live UI RU toggle" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

        # Verify generated mihomo.yaml contains RU bypass rules & encrypted DNS (no plaintext leaks)
        $yamlText = Get-Content -Raw -Path (Join-Path $movedDir "runtime\mihomo.yaml")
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

        $bench.ResetCounters()

        # 9a. Foreign domain MUST go through VPN upstream (SOCKS5 on 19999)
        $codeForeign = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-foreign.lark.test", 19998)
        if ($codeForeign -ne 204) { throw "Foreign domain via VPN failed (HTTP $codeForeign)" }
        if (-not $bench.SawUpstreamTarget("sandbox-foreign.lark.test")) {
            throw "Foreign domain did NOT traverse VPN upstream!"
        }

        # 9b. Private IP (GEOIP,private,DIRECT) MUST succeed DIRECT (204) without entering VPN upstream!
        $codePrivDirect = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "127.0.0.1", 19998)
        if ($codePrivDirect -ne 204) { throw "Private IP DIRECT bypass failed (HTTP $codePrivDirect)" }
        if ($bench.SawUpstreamTarget("127.0.0.1")) {
            throw "Private IP 127.0.0.1 LEAKED into VPN upstream instead of GEOIP,private,DIRECT!"
        }

        # 9c. .ru domain with RU->Direct ON MUST bypass VPN upstream (routed DIRECT, never sent to SOCKS5 upstream!)
        # Note: in offline Sandbox (Networking=Disable), DIRECT dial cannot resolve external DNS, so non-upstream routing proves DIRECT bypass.
        $null = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-test.ru", 19998)
        if ($bench.SawUpstreamTarget("sandbox-test.ru")) {
            throw ".ru domain LEAKED into VPN upstream while RU -> Direct was ON!"
        }

        # 9d. Custom Direct rule (resolved via hosts -> 127.0.0.1) MUST succeed DIRECT (204) and bypass VPN upstream
        $codeDirect = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-direct.lark.test", 19998)
        if ($codeDirect -ne 204) { throw "Custom Direct hosts domain failed (HTTP $codeDirect)" }
        if ($bench.SawUpstreamTarget("sandbox-direct.lark.test")) {
            throw "Custom Direct domain went through VPN upstream instead of DIRECT!"
        }

        # 9e. Custom Block rule MUST be rejected inside mihomo (never reaches HTTP server or VPN upstream)
        $hitsBeforeBlock = $bench.HttpHits
        $codeBlocked = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-blocked.lark.test", 19998)
        if ($codeBlocked -eq 204) { throw "Blocked domain unexpectedly returned HTTP 204!" }
        if ($bench.SawUpstreamTarget("sandbox-blocked.lark.test")) {
            throw "Blocked domain reached VPN upstream!"
        }
        if ($bench.HttpHits -ne $hitsBeforeBlock) {
            throw "Blocked domain reached target HTTP server!"
        }

        # 9f. Toggle RU -> Direct OFF in real Dashboard UI while connected -> hot-reload (same mihomo PID!)
        # and .ru MUST now flip INTO VPN upstream (204 OK)!
        $mihomoPidBeforeRu = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
        $toggledOff = Invoke-CdpEval $script:liveWs "(() => { const s = document.querySelector('button[aria-label=""RU Direct""]'); if (!s) return 'missing'; s.click(); return 'clicked'; })()"
        if ($toggledOff -ne "clicked") { throw "RU Direct switch not found in Dashboard DOM" }

        $reloadedOff = $false
        for ($i = 0; $i -lt 35; $i++) {
            $y = Get-Content -Raw -Path (Join-Path $movedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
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

        $bench.ResetCounters()
        $codeRuProxied = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-test.ru", 19998)
        if ($codeRuProxied -ne 204) { throw ".ru domain via VPN (with RU->Direct OFF) failed (HTTP $codeRuProxied)" }
        if (-not $bench.SawUpstreamTarget("sandbox-test.ru")) {
            throw ".ru domain did NOT route through VPN upstream after toggling RU -> Direct OFF!"
        }

        # Restore RU -> Direct back ON via real UI switch (still zero-downtime hot-reload!)
        Invoke-CdpEval $script:liveWs "(() => { const s = document.querySelector('button[aria-label=""RU Direct""]'); if (s) s.click(); })()" | Out-Null
        for ($i = 0; $i -lt 35; $i++) {
            $y = Get-Content -Raw -Path (Join-Path $movedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
            $st = (Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))") | ConvertFrom-Json
            if ($st.state -eq "connected" -and $y -and ($y -match 'DOMAIN-SUFFIX,ru,DIRECT')) { break }
            Start-Sleep -Milliseconds 300
        }
        $mihomoPidAfterRuOn = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
        if ($mihomoPidAfterRuOn -ne $mihomoPidBeforeRu) {
            throw "mihomo.exe restarted on RU->Direct ON restore (before=$mihomoPidBeforeRu, after=$mihomoPidAfterRuOn)!"
        }
        "RU->Direct bypassed VPN, OFF routed RU->VPN (204), foreign->VPN (204), direct->DIRECT (204), block->REJECT, hot-reload PID=$mihomoPidBeforeRu"
    }

    # 10. Real Throughput & SHA-256 Data Integrity (32 MB HTTP Download + 8 MB SOCKS5 Upload + Live Dashboard MB UI)
    Run-Check "10. Speed & SHA-256 integrity: 32MB HTTP download + 8MB SOCKS5 upload + Dashboard MB UI" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
        $bench.ResetCounters()

        $dl = [SandboxTrafficBench]::DownloadViaHttpProxy("127.0.0.1", 10808, "sandbox-speed.lark.test", 19998, 32)
        if (-not $dl.Sha256Match) { throw "32MB HTTP download failed integrity check: $($dl.Error)" }
        if ($dl.MegaBytesPerSec -lt 10.0) { throw "32MB download throughput unexpectedly low: $([Math]::Round($dl.MegaBytesPerSec, 1)) MB/s" }

        $ul = [SandboxTrafficBench]::UploadViaSocks5Proxy("127.0.0.1", 10808, "sandbox-speed.lark.test", 19998, 8)
        if (-not $ul.Sha256Match) { throw "8MB SOCKS5 upload failed integrity check: $($ul.Error)" }
        if ($ul.MegaBytesPerSec -lt 5.0) { throw "8MB upload throughput unexpectedly low: $([Math]::Round($ul.MegaBytesPerSec, 1)) MB/s" }

        if ($bench.ProxiedBytes -lt 40000000) {
            throw "Expected >= 40MB relayed through SOCKS5 upstream, saw $($bench.ProxiedBytes) bytes"
        }

        # Wait up to 3s for mihomo /connections + /traffic WS to push totals into Dashboard DOM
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
        "DL 32MB=$dlStr [SHA256 OK], UL 8MB=$ulStr [SHA256 OK], UI shows MB"
    }

    # 11. 24x Concurrent Parallel Streams Stress Test (24 MB parallel) + mihomo Memory Leak Check
    Run-Check "11. 24x concurrent parallel streams (24MB) SHA-256 stress & mihomo memory check" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
        $conc = [SandboxTrafficBench]::RunConcurrentDownloads("127.0.0.1", 10808, "sandbox-concurrent.lark.test", 19998, 24, 1)
        if ($conc.Failed -ne 0 -or $conc.Succeeded -ne 24) {
            throw "Concurrent stress failed: ok=$($conc.Succeeded)/24, failed=$($conc.Failed), err=$($conc.FirstError)"
        }
        $mihomoMemMb = [Math]::Round(((Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).WorkingSet64 / 1MB), 1)
        if ($mihomoMemMb -gt 250) {
            throw "mihomo.exe memory usage unexpectedly high after 64MB load: ${mihomoMemMb}MB"
        }
        "24/24 SHA256 OK at $([Math]::Round($conc.AggregateMBps, 1)) MB/s agg, mihomo RAM=${mihomoMemMb}MB"
    }

    # 12. In-UI live server switch (NodeA -> NodeB) + Disconnect -> Reconnect -> Disconnect + zero wait-cursor
    Run-Check "12. In-UI live server switch + Disconnect/Reconnect cycle + zero UI freeze & zero wait-cursor" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

        # Switch server via Dashboard quick server dropdown while connected (must hot-reload: same mihomo PID!)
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

        # Verify traffic still passes immediately after hot switch (0 race / 0 HTTP 502)
        $codeAfterSwitch = [SandboxTrafficBench]::ProbeHttp204ViaProxy("127.0.0.1", 10808, "sandbox-after-switch.lark.test", 19998)
        if ($codeAfterSwitch -ne 204) { throw "Traffic failed after live server switch (HTTP $codeAfterSwitch)" }

        # Click Power to Disconnect via real UI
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

        # Click Power to Reconnect via real UI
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
        "NodeA->NodeB OK, Disconnect->0 mihomo, Reconnect OK, frames=$($raf.frames), waitCursor=false"
    }

    # 13. In-UI navigation across all 6 tabs + live rule add/delete + human-readable Russian error check
    Run-Check "13. In-UI navigation across all 6 tabs + live rule CRUD + clear Russian error formatting" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }

        # Visit every tab (0..5) via real sidebar buttons and verify non-empty DOM & zero JS errors
        for ($tabIdx = 0; $tabIdx -le 5; $tabIdx++) {
            Invoke-CdpEval $script:liveWs "(() => { const nav = document.querySelectorAll('aside nav button'); if (!nav[$tabIdx]) throw new Error('missing tab $tabIdx'); nav[$tabIdx].click(); })()" | Out-Null
            Start-Sleep -Milliseconds 250
            $txtLen = [int](Invoke-CdpEval $script:liveWs "(document.querySelector('main')?.innerText || '').trim().length")
            if ($txtLen -lt 15) { throw "Tab #$tabIdx rendered empty/black screen (textLen=$txtLen)" }
        }

        # On Settings (tab 5), also cycle through all Settings sub-tabs (role="tab") and verify zero crashes!
        $subTabCount = [int](Invoke-CdpEval $script:liveWs "document.querySelectorAll('[role=""tab""]').length")
        if ($subTabCount -lt 4) { throw "Expected >= 4 Settings sub-tabs, found $subTabCount" }
        for ($stIdx = 0; $stIdx -lt $subTabCount; $stIdx++) {
            Invoke-CdpEval $script:liveWs "document.querySelectorAll('[role=""tab""]')[$stIdx].click()" | Out-Null
            Start-Sleep -Milliseconds 150
            $subLen = [int](Invoke-CdpEval $script:liveWs "(document.querySelector('main')?.innerText || '').trim().length")
            if ($subLen -lt 20) { throw "Settings sub-tab #$stIdx rendered empty (textLen=$subLen)" }
        }

        # Navigate back to Dashboard (tab 0)
        Invoke-CdpEval $script:liveWs "document.querySelectorAll('aside nav button')[0].click()" | Out-Null
        Start-Sleep -Milliseconds 150

        # Add a live custom Block rule via IPC & wait for background hot-reload (same mihomo PID!), then verify it blocks & delete cleanly
        $mihomoPidBeforeRule = (Get-Process -Name "mihomo" -ErrorAction Stop | Select-Object -First 1).Id
        Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('save_network_rule', { rule: { id: 'sb-dyn-block', matchType: 'domain', value: 'sandbox-dyn-blocked.lark.test', action: 'block', enabled: true, comment: 'dyn' } }).then(() => 'ok')" | Out-Null
        $dynApplied = $false
        for ($i = 0; $i -lt 35; $i++) {
            $y = Get-Content -Raw -Path (Join-Path $movedDir "runtime\mihomo.yaml") -ErrorAction SilentlyContinue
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

        # Check invalid profile import returns clean structured error (no panic)
        $impErr = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('import_profiles', { input: 'definitely-not-a-valid-uri://broken' }).then(() => 'UNEXPECTED_OK', e => String(typeof e === 'string' ? e : (e.message || JSON.stringify(e))))"
        if ($impErr -eq "UNEXPECTED_OK") { throw "Invalid URI import unexpectedly succeeded!" }

        $errsJson = Invoke-CdpEval $script:liveWs "JSON.stringify(window.__sandboxPageErrors || [])"
        if ($errsJson -and $errsJson.Trim() -ne "[]") { throw "Uncaught JS errors across tabs: $errsJson" }
        "6/6 tabs rendered cleanly, live dynamic rule blocked & deleted, 0 JS errors"
    }

    # 14. Watchdog detects forcible mihomo.exe kill -> state == error -> 1-click reconnect -> clean disconnect
    Run-Check "14. Watchdog detects forced mihomo.exe kill -> transitions to error -> 1-click reconnect & disconnect" {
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

        # Single click on Power button MUST immediately reconnect (no double-click disconnect required!)
        Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); if (b) b.click(); })()" | Out-Null
        $recovered = $false
        for ($i = 0; $i -lt 40; $i++) {
            $lastSt = Invoke-CdpEval $script:liveWs "window.__TAURI_INTERNALS__.invoke('get_status').then(s => JSON.stringify(s))"
            $btnReady = (Invoke-CdpEval $script:liveWs "(() => { const b = document.querySelector('button[aria-label$=""VPN""]'); return Boolean(b && !b.disabled && b.getAttribute('aria-label') === 'Отключить VPN'); })()") -eq $true
            if ((($lastSt | ConvertFrom-Json).state -eq "connected") -and $btnReady) { $recovered = $true; break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $recovered) { throw "1-click reconnect after mihomo crash failed: $lastSt" }

        # Clean disconnect via UI button and verify 0 orphaned mihomo processes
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

    # 15. Pre-flight port conflict detection (127.0.0.1:10808 occupied by another process)
    Run-Check "15. Port conflict (127.0.0.1:10808 occupied) surfaces clear Russian error & leaves 0 zombie mihomo" {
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

    # 16. Missing bin\mihomo.exe graceful error handling (no crash/panic)
    Run-Check "16. Missing bin\mihomo.exe returns clear error without crashing UI" {
        if ($null -eq $script:liveWs) { throw "Skipped: live session unavailable" }
        $mihomoExe = Join-Path $movedDir "bin\mihomo.exe"
        $mihomoBak = Join-Path $movedDir "bin\mihomo.exe.bak"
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

    # 16b. Audit runtime\mihomo.log for zero error/fatal/listener/DNS-bind failures
    Run-Check "16b. Audit runtime\mihomo.log (0 level=error / fatal / listen err / DNS bind errors)" {
        $mihomoLogFile = Join-Path $movedDir "runtime\mihomo.log"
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
        "Clean mihomo.log ($lineCount lines, 0 error/fatal entries)"
    }
} finally {
    $bench.Dispose()
    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
}

# 17. Real crash-recovery on service restart: orphaned Lark-NRPT-Managed key + dirty-state.json
Run-Check "17. Service restart crash-recovery cleans orphaned Lark-NRPT-Managed keys & dirty-state.json" {
    $nrptRoot = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
    $fakeRule = Join-Path $nrptRoot "Lark-NRPT-CrashTest"
    New-Item -Path $fakeRule -Force | Out-Null
    New-ItemProperty -Path $fakeRule -Name "Comment" -Value "Lark-NRPT-Managed" -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $fakeRule -Name "Version" -Value 2 -PropertyType DWord -Force | Out-Null

    $dirtyDir = Join-Path $movedDir "runtime"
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

# 17b. Real kernel WFP ConnectedLeakGuard (private/LAN/DNS53 blocks + loopback permit) & transient reload shield
Run-Check "17b. Real kernel WFP ConnectedLeakGuard & transient reload shield filters in Windows BFE" {
    $svcMoved = Join-Path $movedDir "lark-service.exe"
    $psExe = (Get-Process -Id $PID -ErrorAction Stop).Path
    $wfpProbeDir = "C:\LarkWfpProbe"
    New-Item -ItemType Directory -Force -Path $wfpProbeDir | Out-Null
    $probeExe = Join-Path $wfpProbeDir "wfp-probe.exe"

    Add-Type -OutputType ConsoleApplication -OutputAssembly $probeExe -ReferencedAssemblies @("System.dll") -TypeDefinition @"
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

    $localListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $localListener.Start()
    $localPort = ([System.Net.IPEndPoint]$localListener.LocalEndpoint).Port
    $acceptTask = $localListener.AcceptTcpClientAsync()

    function Invoke-LarkPipeRpc([string]$JsonLine) {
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

    function Get-LarkKernelWfpFilters([string]$OutXml) {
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

    try {
        # Authorize this PowerShell process to talk to real SYSTEM LarkHelperService over Named Pipe
        & $svcMoved --install --caller-sid $sid --caller-exe $psExe
        if ($LASTEXITCODE -ne 0) { throw "Reinstall LarkHelperService for WFP probe failed (exit $LASTEXITCODE)" }

        $escExe = $probeExe.Replace('\', '\\')

        # Phase A: ConnectedLeakGuard (blockActive=false, real KS target)
        $reqConnected = '{"op":"setKillSwitchState","blockActive":false,"targets":[{"appId":"sandbox-wfp-probe","executablePaths":["' + $escExe + '"],"packageFamilyName":null,"persistent":false}],"transientTargets":[],"proxifyreExePath":null,"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc $reqConnected

        $connFilters = Get-LarkKernelWfpFilters (Join-Path $wfpProbeDir "wfp-connected.xml")
        $connPermits = @($connFilters | Where-Object { $_.action.type -eq "FWP_ACTION_PERMIT" })
        $connBlocks = @($connFilters | Where-Object { $_.action.type -eq "FWP_ACTION_BLOCK" })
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

        # Verify live loopback TCP connect from wfp-probe.exe SUCCEEDS under ConnectedLeakGuard
        & $probeExe "127.0.0.1" "$localPort"
        if ($LASTEXITCODE -ne 0) {
            throw "Loopback 127.0.0.1:$localPort was blocked under ConnectedLeakGuard (exit $LASTEXITCODE)!"
        }
        if ($acceptTask.Wait(1000)) { try { $acceptTask.Result.Dispose() } catch {} }
        $acceptTask = $localListener.AcceptTcpClientAsync()

        # Phase B: Transient WFP reload shield (blockActive=true, targets=[], transientTargets=[wfp-probe.exe])
        $reqTransient = '{"op":"setKillSwitchState","blockActive":true,"targets":[],"transientTargets":[{"appId":"sandbox-wfp-transient","executablePaths":["' + $escExe + '"],"packageFamilyName":null,"persistent":false}],"proxifyreExePath":null,"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc $reqTransient

        $trFilters = Get-LarkKernelWfpFilters (Join-Path $wfpProbeDir "wfp-transient.xml")
        $trBlockNames = @($trFilters | Where-Object { $_.action.type -eq "FWP_ACTION_BLOCK" } | ForEach-Object { [string]$_.displayData.name })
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

        # Loopback MUST still succeed under transient reload shield
        & $probeExe "127.0.0.1" "$localPort"
        if ($LASTEXITCODE -ne 0) {
            throw "Loopback 127.0.0.1:$localPort was blocked under transient WFP reload shield (exit $LASTEXITCODE)!"
        }
        if ($acceptTask.Wait(1000)) { try { $acceptTask.Result.Dispose() } catch {} }

        # Transient targets MUST NEVER be persisted to Windows Firewall
        $fwOut = (netsh advfirewall firewall show rule name=all 2>&1 | Out-String)
        if ($fwOut -match 'Lark-Managed-KS-') {
            throw "Transient WFP reload shield leaked a persistent Lark-Managed-KS-* Windows Firewall rule!"
        }

        # Phase C: Release all dynamic WFP filters
        $reqRelease = '{"op":"setKillSwitchState","blockActive":false,"targets":[],"transientTargets":[],"proxifyreExePath":null,"blockInboundInterfaces":[]}'
        $null = Invoke-LarkPipeRpc $reqRelease

        $clearedFilters = Get-LarkKernelWfpFilters (Join-Path $wfpProbeDir "wfp-cleared.xml")
        if ($clearedFilters.Count -ne 0) {
            throw "Expected 0 residual Lark WFP kernel filters after release, found $($clearedFilters.Count)"
        }

        "ConnectedLeakGuard=$($connBlocks.Count) blocks + $($connPermits.Count) loopback permits, TransientShield=$($trBlockNames.Count) full blocks (0 FW rules), Cleared=0"
    } finally {
        try { $localListener.Stop() } catch {}
        Remove-Item -Recurse -Force $wfpProbeDir -ErrorAction SilentlyContinue
    }
}

# 18. Real Windows Defender Firewall Lark-Managed-* rule cleanup on --uninstall
Run-Check "18. --uninstall deletes real Windows Firewall Lark-Managed-* rules & removes SCM cleanly" {
    $svcMoved = Join-Path $movedDir "lark-service.exe"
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

# 19. 3x consecutive back-to-back Install -> Running -> Uninstall SCM torture loop
Run-Check "19. 3x back-to-back Install -> Running -> Uninstall SCM torture cycle (0 sleep)" {
    $svcMoved = Join-Path $movedDir "lark-service.exe"
    $appMoved = Join-Path $movedDir "lark.exe"
    for ($round = 1; $round -le 3; $round++) {
        & $svcMoved --install --caller-sid $sid --caller-exe $appMoved
        if ($LASTEXITCODE -ne 0) { throw "Round $round install failed (exit $LASTEXITCODE)" }
        $svc = Get-Service -Name "LarkHelperService" -ErrorAction Stop
        if ($svc.Status -ne "Running") { throw "Round $round service status=$($svc.Status)" }

        & $svcMoved --uninstall
        if ($LASTEXITCODE -ne 0) { throw "Round $round uninstall failed (exit $LASTEXITCODE)" }
        $gone = Get-Service -Name "LarkHelperService" -ErrorAction SilentlyContinue
        if ($null -ne $gone) { throw "Round $round service remained in SCM after uninstall" }
    }
}

# 20. Fresh portable folder auto-bootstraps + clean WebView2 + production CLI hardening (SDDL / --test-pipe)
Run-Check "20. Fresh portable boot (clean WebView2, no Error dialog) & production CLI hardening" {
    Stop-AllLarkUi
    Disable-SandboxCdpPolicy
    $freshDir = "C:\LarkFresh"
    Copy-LarkFolder $freshDir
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

    $svcMoved = Join-Path $movedDir "lark-service.exe"
    $appMoved = Join-Path $movedDir "lark.exe"
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $svcMoved --install --caller-sid "S-1-5-21-1)(A;;GA;;;WD" --caller-exe $appMoved 2>&1 | Out-Null
        $rc1 = $LASTEXITCODE
        & $svcMoved --test-pipe "\\.\pipe\lark-test-evil" --test-state "C:\evil.json" 2>&1 | Out-Null
        $rc2 = $LASTEXITCODE
        & $svcMoved --install --caller-sid $sid --caller-exe $appMoved --replace-target "C:\Windows\System32\lark-service.exe" 2>&1 | Out-Null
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

$failed = @($results | Where-Object { $_.status -eq "FAIL" }).Count
$summary = [pscustomobject]@{
    timestamp = (Get-Date).ToString("o")
    passed = @($results | Where-Object { $_.status -eq "PASS" }).Count
    failed = $failed
    checks = $results
}
$tmpReport = "$reportPath.tmp"
$summary | ConvertTo-Json -Depth 5 | Set-Content -Path $tmpReport -Encoding UTF8
Move-Item -Force $tmpReport $reportPath
Write-Host "`nReport saved to $reportPath (passed=$($summary.passed), failed=$failed)"
Stop-Transcript | Out-Null
